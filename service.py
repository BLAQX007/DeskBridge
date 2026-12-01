"""Business logic for DeskBridge: tickets, incidents, remote sessions, audit and analytics.

Every public function takes the authenticated `user` dict and enforces role + tenant scoping,
so server.py stays a thin HTTP layer.
"""
import hmac
import json
import threading
import time
from collections import Counter
from datetime import timedelta

import config
import database
import insights
from database import audit, db, fmt, fmt_id, now_str, parse, utcnow
from playbooks import PLAYBOOKS
from security import new_pin, pin_digest

ACTIONS = set(PLAYBOOKS) | {"PING"}


class ApiError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


# ----------------------------------------------------------------------------- helpers
def _require(user, role):
    if user["role"] != role:
        raise ApiError(403, "Your account is not allowed to do that.")


def _marks(items):
    return ",".join("?" * len(items))


def parse_id(value):
    s = str(value).upper()
    if s.startswith("DB-"):
        s = s[3:]
    if not s.isdigit():
        raise ApiError(400, "Invalid ticket id.")
    return int(s)


def _load_ticket(c, user, tid):
    row = c.execute("SELECT * FROM tickets WHERE id=?", (tid,)).fetchone()
    if not row:
        raise ApiError(404, "Ticket not found.")
    if user["role"] == "client":
        allowed = row["client_username"] == user["username"]
    else:
        allowed = row["tenant"] in user["tenants"]
    if not allowed:
        raise ApiError(404, "Ticket not found.")
    return row


def _sla(row):
    due = row["sla_due"]
    if not due:
        return "n/a", None
    due_dt = parse(due)
    if row["status"].startswith("Resolved"):
        met = row["resolved_at"] and parse(row["resolved_at"]) <= due_dt
        return ("met" if met else "breached"), None
    left = int((due_dt - utcnow()).total_seconds() // 60)
    total = config.SLA_HOURS.get(row["priority"][:2], 24) * 60
    if left < 0:
        return "breached", left
    if left < total * 0.25:
        return "at_risk", left
    return "ok", left


def _ticket_dict(row, full=False):
    d = dict(row)
    d["ticket_id"] = fmt_id(d.pop("id"))
    d["sla_state"], d["sla_minutes_left"] = _sla(row)
    now = now_str()
    revoked = bool(d.pop("remote_revoked"))
    pin_hash = d.pop("pin_hash")
    d["remote_enabled"] = bool(pin_hash) and not revoked
    d["remote_unlocked"] = bool(d["remote_unlocked_until"]) and d["remote_unlocked_until"] > now and not revoked
    d["remote_code_expired"] = bool(d["pin_expires_at"]) and d["pin_expires_at"] < now
    d.pop("pin_attempts", None)
    telemetry = d.pop("telemetry_json")
    recorder = d.pop("recorder_json")
    if full:
        d["telemetry"] = json.loads(telemetry) if telemetry else None
        d["recorder"] = json.loads(recorder) if recorder else None
    return d


def _append_notes(existing, new, actor):
    if not new:
        return existing or ""
    line = f"[{now_str()} UTC {actor}] {new}"
    return f"{existing}\n{line}" if existing else line


def _incident_brief(row):
    return {
        "id": row["id"], "error_code": row["error_code"], "title": row["title"], "status": row["status"],
        "client_message": row["client_message"], "eta_text": row["eta_text"],
    }


def _creation_result(tid, pin, incident):
    return {
        "ticket_id": fmt_id(tid),
        "remote_pin": pin,
        "pin_expires_minutes": config.PIN_TTL_MINUTES if pin else None,
        "incident": incident,
    }


def _issue_pin(c, tid):
    pin = new_pin()
    exp = fmt(utcnow() + timedelta(minutes=config.PIN_TTL_MINUTES))
    c.execute(
        "UPDATE tickets SET pin_hash=?, pin_expires_at=?, pin_attempts=0, remote_revoked=0, "
        "remote_unlocked_until=NULL, remote_unlocked_by=NULL WHERE id=?",
        (pin_digest(tid, pin), exp, tid),
    )
    return pin


def _link_incident(c, tid, tenant, code):
    """Joins the ticket to an open incident, or opens one when enough machines report the same fault."""
    if code == "SYS-OK-000":
        return None
    inc = c.execute(
        "SELECT * FROM incidents WHERE tenant=? AND error_code=? AND status='Open'", (tenant, code)
    ).fetchone()
    if inc:
        c.execute("UPDATE tickets SET incident_id=? WHERE id=?", (inc["id"], tid))
        return _incident_brief(inc)
    since = fmt(utcnow() - timedelta(minutes=config.INCIDENT_WINDOW_MINUTES))
    rows = c.execute(
        "SELECT id, hostname FROM tickets WHERE tenant=? AND error_code=? AND created_at>=? "
        "AND status IN ('Open','Escalated') AND incident_id IS NULL",
        (tenant, code, since),
    ).fetchall()
    hosts = {r["hostname"] for r in rows}
    if len(hosts) < config.INCIDENT_THRESHOLD:
        return None
    now = now_str()
    cur = c.execute(
        "INSERT INTO incidents (tenant, error_code, title, status, created_at, updated_at, eta_text, client_message) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (tenant, code, f"Possible outage: {code} reported by {len(hosts)} machines", "Open", now, now, "",
         "IT is aware of this issue and is investigating. You don't need to log another ticket."),
    )
    iid = cur.lastrowid
    c.execute(
        f"UPDATE tickets SET incident_id=? WHERE id IN ({_marks(rows)})", [iid, *[r["id"] for r in rows]]
    )
    audit(c, "system", "system", "incident_opened", None, f"#{iid} {code} on {len(hosts)} machines")
    return _incident_brief(c.execute("SELECT * FROM incidents WHERE id=?", (iid,)).fetchone())


def _expire_commands(c):
    cutoff = fmt(utcnow() - timedelta(seconds=config.COMMAND_EXPIRY_SECONDS))
    c.execute(
        "UPDATE commands SET status='expired', finished_at=? WHERE status IN ('queued','delivered') AND created_at<?",
        (now_str(), cutoff),
    )


def _revoke_remote_sql(c, tid):
    c.execute(
        "UPDATE tickets SET remote_revoked=1, remote_unlocked_until=NULL, remote_unlocked_by=NULL, pin_hash=NULL WHERE id=?",
        (tid,),
    )
    c.execute(
        "UPDATE commands SET status='expired', finished_at=? WHERE ticket_id=? AND status IN ('queued','delivered')",
        (now_str(), tid),
    )


# -------------------------------------------------------------------------------- auth
_failures = {}
_failures_lock = threading.Lock()


def login(username, password):
    username = (username or "").strip()
    if not username or not isinstance(password, str):
        raise ApiError(400, "Username and password are required.")
    now = time.time()
    with _failures_lock:
        recent = [t for t in _failures.get(username, []) if now - t < config.LOGIN_LOCK_SECONDS]
        _failures[username] = recent
        locked = len(recent) >= config.LOGIN_MAX_FAILURES
    if locked:
        raise ApiError(429, "Too many failed attempts. Try again in a few minutes.")
    user = database.authenticate(username, password)
    if not user:
        with _failures_lock:
            _failures.setdefault(username, []).append(now)
        with db() as c:
            audit(c, username[:60], "unknown", "login_failed")
        raise ApiError(401, "Invalid username or password.")
    with _failures_lock:
        _failures.pop(username, None)
    token = database.create_session(username)
    with db() as c:
        audit(c, username, user["role"], "login")
    return {"token": token, "user": database.user_from_token(token)}


def reset_login_throttle():
    with _failures_lock:
        _failures.clear()


# ----------------------------------------------------------------------------- tickets
def create_ticket(user, body):
    _require(user, "client")
    report = body.get("report") or {}
    diag = report.get("diagnosis") or {}
    mode = body.get("support_mode")
    if mode not in config.SUPPORT_MODES:
        raise ApiError(400, "Invalid support mode.")
    for key in ("error_code", "itil_category", "priority", "summary"):
        if not isinstance(diag.get(key), str) or not diag[key]:
            raise ApiError(400, f"Report is missing diagnosis.{key}.")
    recorder = body.get("recorder")
    recorder_json = json.dumps(recorder) if recorder else None
    if recorder_json and len(recorder_json) > 200_000:
        raise ApiError(413, "Recorder data too large.")
    hostname = str(report.get("hostname") or "unknown")[:100]
    now = utcnow()
    pending = mode == "Self-Troubleshoot"
    status = config.STATUS_PENDING_SELF if pending else "Open"
    due = None if pending else insights.sla_due(diag["priority"], now)
    with db() as c:
        cur = c.execute(
            """INSERT INTO tickets (tenant, created_at, client_username, hostname, os_info, error_code,
                   itil_category, priority, technical_summary, ai_plain_explanation, support_mode, status,
                   assigned_tier, tech_notes, sla_due, telemetry_json, recorder_json)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (user["tenant"], fmt(now), user["username"], hostname, str(report.get("os_info") or "")[:100],
             diag["error_code"], diag["itil_category"], diag["priority"], diag["summary"][:500],
             insights.decode(diag["error_code"], diag["summary"]), mode, status,
             "Tier 1 - Service Desk", "", due, json.dumps(report.get("telemetry")), recorder_json),
        )
        tid = cur.lastrowid
        pin = _issue_pin(c, tid) if mode == "Remote Access (Authorized)" else None
        incident = None if pending else _link_incident(c, tid, user["tenant"], diag["error_code"])
        audit(c, user["username"], "client", "ticket_created", tid, f"{diag['error_code']} via {mode}")
    return _creation_result(tid, pin, incident)


def confirm_self_service(user, ticket_id, body):
    _require(user, "client")
    tid = parse_id(ticket_id)
    fixed = bool(body.get("fixed"))
    mode = body.get("support_mode")
    if not fixed and mode not in config.IT_MODES:
        raise ApiError(400, "Choose an IT support option.")
    now = utcnow()
    with db() as c:
        row = _load_ticket(c, user, tid)
        if row["status"] != config.STATUS_PENDING_SELF:
            raise ApiError(409, "This ticket is not awaiting confirmation.")
        if fixed:
            c.execute("UPDATE tickets SET status='Resolved (Self-Service)', resolved_at=? WHERE id=?",
                      (fmt(now), tid))
            audit(c, user["username"], "client", "self_service_resolved", tid)
            return _creation_result(tid, None, None)
        c.execute(
            "UPDATE tickets SET status='Open', support_mode=?, sla_due=?, tech_notes=? WHERE id=?",
            (mode, insights.sla_due(row["priority"], now),
             _append_notes("", "Client reported the self-service steps did not fix the issue.", "system"), tid),
        )
        pin = _issue_pin(c, tid) if mode == "Remote Access (Authorized)" else None
        incident = _link_incident(c, tid, row["tenant"], row["error_code"])
        audit(c, user["username"], "client", "self_service_failed", tid, f"escalated via {mode}")
    return _creation_result(tid, pin, incident)


def request_remote(user, ticket_id):
    """Client asks for a fresh session code on an existing, unresolved ticket."""
    _require(user, "client")
    tid = parse_id(ticket_id)
    with db() as c:
        row = _load_ticket(c, user, tid)
        if row["status"].startswith("Resolved") or row["status"] == config.STATUS_PENDING_SELF:
            raise ApiError(409, "Remote help can only be requested on an open ticket.")
        pin = _issue_pin(c, tid)
        c.execute("UPDATE tickets SET support_mode='Remote Access (Authorized)' WHERE id=?", (tid,))
        audit(c, user["username"], "client", "remote_requested", tid)
    return _creation_result(tid, pin, None)


def list_tickets(user):
    with db() as c:
        if user["role"] == "client":
            rows = c.execute("SELECT * FROM tickets WHERE client_username=? ORDER BY id DESC LIMIT 200",
                             (user["username"],)).fetchall()
        else:
            rows = c.execute(
                f"SELECT * FROM tickets WHERE tenant IN ({_marks(user['tenants'])}) AND status != ? "
                "ORDER BY id DESC LIMIT 500",
                [*user["tenants"], config.STATUS_PENDING_SELF],
            ).fetchall()
    return {"tickets": [_ticket_dict(r) for r in rows]}


def get_ticket(user, ticket_id):
    tid = parse_id(ticket_id)
    with db() as c:
        row = _load_ticket(c, user, tid)
        d = _ticket_dict(row, full=True)
        if user["role"] == "it_team":
            d["similar"] = insights.similar_tickets(c, row, user["tenants"])
            d["suggestion"] = insights.suggest(c, row, user["tenants"])
            d["commands"] = [
                {"id": r["id"], "action": r["action"], "status": r["status"], "tech": r["tech_username"],
                 "created_at": r["created_at"], "verification": json.loads(r["verification_json"] or "null")}
                for r in c.execute("SELECT * FROM commands WHERE ticket_id=? ORDER BY id DESC LIMIT 20", (tid,))
            ]
            inc = c.execute("SELECT * FROM incidents WHERE id=?", (row["incident_id"],)).fetchone() \
                if row["incident_id"] else None
            d["incident"] = _incident_brief(inc) if inc else None
    return d


def escalate_ticket(user, ticket_id, notes):
    _require(user, "it_team")
    tid = parse_id(ticket_id)
    with db() as c:
        row = _load_ticket(c, user, tid)
        if row["status"].startswith("Resolved") or row["status"] == config.STATUS_PENDING_SELF:
            raise ApiError(409, "Only open tickets can be escalated.")
        c.execute(
            "UPDATE tickets SET assigned_tier='Tier 2 - Specialist Engineering', status='Escalated', tech_notes=? WHERE id=?",
            (_append_notes(row["tech_notes"], notes or "Escalated to Tier 2.", user["username"]), tid),
        )
        audit(c, user["username"], "it_team", "ticket_escalated", tid, notes or "")
    return {"ok": True}


def _proof_line(c, tid, command_id):
    if not command_id:
        return ""
    cmd = c.execute("SELECT * FROM commands WHERE id=? AND ticket_id=?", (command_id, tid)).fetchone()
    if not cmd or cmd["status"] != "success" or not cmd["verification_json"]:
        return ""
    v = json.loads(cmd["verification_json"])
    mark = "improved" if v.get("improved") else "no change"
    return (f"Verified after {cmd['action']}: {v.get('before_code')} ({v.get('before_priority')}) -> "
            f"{v.get('after_code')} ({v.get('after_priority')}) [{mark}]")


def resolve_ticket(user, ticket_id, notes, command_id=None):
    _require(user, "it_team")
    tid = parse_id(ticket_id)
    with db() as c:
        row = _load_ticket(c, user, tid)
        if row["status"].startswith("Resolved"):
            raise ApiError(409, "Ticket is already resolved.")
        text = "\n".join(x for x in [(notes or "").strip(), _proof_line(c, tid, command_id)] if x) or "Resolved."
        c.execute(
            "UPDATE tickets SET status='Resolved', resolved_at=?, tech_notes=? WHERE id=?",
            (now_str(), _append_notes(row["tech_notes"], text, user["username"]), tid),
        )
        _revoke_remote_sql(c, tid)
        audit(c, user["username"], "it_team", "ticket_resolved", tid, text)
    return {"ok": True}


# --------------------------------------------------------------------- remote sessions
def unlock_remote(user, ticket_id, pin):
    _require(user, "it_team")
    tid = parse_id(ticket_id)
    pin = str(pin or "").strip()
    err = None
    with db() as c:
        row = _load_ticket(c, user, tid)
        now = now_str()
        if not row["pin_hash"] or row["remote_revoked"]:
            err = (409, "Remote access is not enabled for this ticket.")
        elif row["pin_expires_at"] < now:
            err = (410, "Session code expired. Ask the client to request remote help again.")
        elif row["pin_attempts"] >= config.PIN_MAX_ATTEMPTS:
            err = (429, "Too many wrong codes. Ask the client to request remote help again.")
        elif not hmac.compare_digest(pin_digest(tid, pin), row["pin_hash"]):
            c.execute("UPDATE tickets SET pin_attempts = pin_attempts + 1 WHERE id=?", (tid,))
            audit(c, user["username"], "it_team", "remote_unlock_failed", tid, "wrong code")
            err = (403, "Incorrect session code.")
        else:
            until = fmt(utcnow() + timedelta(minutes=config.REMOTE_SESSION_MINUTES))
            c.execute(
                "UPDATE tickets SET remote_unlocked_until=?, remote_unlocked_by=?, pin_attempts=0 WHERE id=?",
                (until, user["username"], tid),
            )
            audit(c, user["username"], "it_team", "remote_unlocked", tid)
            return {"unlocked_until": until}
    raise ApiError(*err)  # raised after the with-block so the failed-attempt counter is committed


def revoke_remote(user, ticket_id):
    _require(user, "client")
    tid = parse_id(ticket_id)
    with db() as c:
        _load_ticket(c, user, tid)
        _revoke_remote_sql(c, tid)
        audit(c, user["username"], "client", "remote_revoked", tid)
    return {"ok": True}


def queue_command(user, body):
    _require(user, "it_team")
    tid = parse_id(body.get("ticket_id"))
    action = body.get("action")
    if action not in ACTIONS:
        raise ApiError(400, "Unknown playbook.")
    with db() as c:
        row = _load_ticket(c, user, tid)
        now = now_str()
        _expire_commands(c)
        if row["status"].startswith("Resolved"):
            raise ApiError(409, "Ticket is already resolved.")
        if row["remote_revoked"] or not row["pin_hash"]:
            raise ApiError(409, "Remote access is not enabled for this ticket.")
        if (not row["remote_unlocked_until"] or row["remote_unlocked_until"] < now
                or row["remote_unlocked_by"] != user["username"]):
            raise ApiError(403, "Unlock the remote session with the client's code first.")
        if c.execute("SELECT 1 FROM commands WHERE ticket_id=? AND status IN ('queued','delivered')", (tid,)).fetchone():
            raise ApiError(409, "Another action is still waiting on the client.")
        cur = c.execute(
            "INSERT INTO commands (ticket_id, tech_username, action, status, created_at) VALUES (?,?,?,?,?)",
            (tid, user["username"], action, "queued", now),
        )
        audit(c, user["username"], "it_team", "command_queued", tid, action)
        return {"command_id": cur.lastrowid}


def _claim_command(user, hostname):
    with db() as c:
        _expire_commands(c)
        row = c.execute(
            """SELECT cmd.*, u.full_name AS tech_name, u.org AS tech_org FROM commands cmd
               JOIN tickets t ON t.id = cmd.ticket_id
               JOIN users u ON u.username = cmd.tech_username
               WHERE cmd.status='queued' AND t.client_username=? AND t.hostname=?
                 AND t.remote_revoked=0 AND t.remote_unlocked_until > ?
               ORDER BY cmd.id LIMIT 1""",
            (user["username"], hostname, now_str()),
        ).fetchone()
        if not row:
            return None
        cur = c.execute("UPDATE commands SET status='delivered', delivered_at=? WHERE id=? AND status='queued'",
                        (now_str(), row["id"]))
        if cur.rowcount == 0:
            return None
        audit(c, user["username"], "client", "command_delivered", row["ticket_id"], row["action"])
        return {"id": row["id"], "ticket_id": fmt_id(row["ticket_id"]), "action": row["action"],
                "tech_name": row["tech_name"], "tech_org": row["tech_org"]}


def agent_poll(user, hostname):
    """Long-poll used by the client agent (outbound-only, so it works through NAT and firewalls)."""
    _require(user, "client")
    deadline = time.time() + config.POLL_WAIT_SECONDS
    while True:
        cmd = _claim_command(user, hostname)
        if cmd or time.time() >= deadline:
            return {"command": cmd}
        time.sleep(1)


def post_result(user, command_id, body):
    _require(user, "client")
    with db() as c:
        row = c.execute(
            "SELECT cmd.*, t.client_username FROM commands cmd JOIN tickets t ON t.id = cmd.ticket_id WHERE cmd.id=?",
            (command_id,),
        ).fetchone()
        if not row or row["client_username"] != user["username"]:
            raise ApiError(404, "Command not found.")
        if row["status"] != "delivered":
            raise ApiError(409, "This command is no longer waiting for a result.")
        approved, ok = bool(body.get("approved")), bool(body.get("ok"))
        status = "declined" if not approved else ("success" if ok else "error")
        verification = body.get("verification")
        verification_json = json.dumps(verification) if isinstance(verification, dict) else None
        if verification_json and len(verification_json) > 20_000:
            raise ApiError(413, "Verification payload too large.")
        c.execute(
            "UPDATE commands SET status=?, finished_at=?, output=?, verification_json=? WHERE id=?",
            (status, now_str(), str(body.get("output") or "")[:4000], verification_json, command_id),
        )
        audit(c, user["username"], "client", f"command_{status}", row["ticket_id"], row["action"])
    return {"ok": True}


def get_command(user, command_id):
    _require(user, "it_team")
    with db() as c:
        _expire_commands(c)
        row = c.execute(
            "SELECT cmd.*, t.tenant FROM commands cmd JOIN tickets t ON t.id = cmd.ticket_id WHERE cmd.id=?",
            (command_id,),
        ).fetchone()
        if not row or row["tenant"] not in user["tenants"]:
            raise ApiError(404, "Command not found.")
        return {
            "id": row["id"], "ticket_id": fmt_id(row["ticket_id"]), "action": row["action"],
            "status": row["status"], "output": row["output"] or "",
            "verification": json.loads(row["verification_json"] or "null"),
        }


# ------------------------------------------------------------------------------ incidents
def list_incidents(user):
    _require(user, "it_team")
    with db() as c:
        rows = c.execute(
            f"""SELECT i.*, (SELECT COUNT(*) FROM tickets t WHERE t.incident_id = i.id) AS ticket_count
                FROM incidents i WHERE i.tenant IN ({_marks(user['tenants'])})
                ORDER BY (i.status='Open') DESC, i.id DESC LIMIT 50""",
            user["tenants"],
        ).fetchall()
    return {"incidents": [dict(r) for r in rows]}


def active_incidents(user):
    with db() as c:
        rows = c.execute(
            f"SELECT * FROM incidents WHERE status='Open' AND tenant IN ({_marks(user['tenants'])}) ORDER BY id DESC",
            user["tenants"],
        ).fetchall()
    return {"incidents": [_incident_brief(r) for r in rows]}


def _load_incident(c, user, iid):
    row = c.execute("SELECT * FROM incidents WHERE id=?", (iid,)).fetchone()
    if not row or row["tenant"] not in user["tenants"]:
        raise ApiError(404, "Incident not found.")
    return row


def update_incident(user, iid, body):
    _require(user, "it_team")
    with db() as c:
        _load_incident(c, user, iid)
        c.execute(
            "UPDATE incidents SET eta_text=?, client_message=?, updated_at=? WHERE id=?",
            (str(body.get("eta_text") or "")[:200], str(body.get("client_message") or "")[:300], now_str(), iid),
        )
        audit(c, user["username"], "it_team", "incident_updated", None, f"#{iid}")
    return {"ok": True}


def resolve_incident(user, iid, body):
    _require(user, "it_team")
    note = str(body.get("note") or "").strip()
    with db() as c:
        _load_incident(c, user, iid)
        c.execute("UPDATE incidents SET status='Resolved', updated_at=? WHERE id=?", (now_str(), iid))
        count = 0
        if body.get("resolve_linked"):
            for t in c.execute(
                "SELECT * FROM tickets WHERE incident_id=? AND status IN ('Open','Escalated')", (iid,)
            ).fetchall():
                c.execute(
                    "UPDATE tickets SET status='Resolved', resolved_at=?, tech_notes=? WHERE id=?",
                    (now_str(), _append_notes(t["tech_notes"], f"Resolved with incident #{iid}. {note}".strip(),
                                              user["username"]), t["id"]),
                )
                _revoke_remote_sql(c, t["id"])
                count += 1
        audit(c, user["username"], "it_team", "incident_resolved", None, f"#{iid}, {count} ticket(s) closed")
    return {"ok": True, "tickets_resolved": count}


# ----------------------------------------------------------------------- AI, audit, stats
def ai_next_step(user, ticket_id):
    _require(user, "it_team")
    tid = parse_id(ticket_id)
    with db() as c:
        row = _load_ticket(c, user, tid)
        recorder = json.loads(row["recorder_json"] or "null") or {}
        payload = {
            "error_code": row["error_code"],
            "summary": row["technical_summary"],
            "telemetry": json.loads(row["telemetry_json"] or "null"),
            "recorder_findings": (recorder.get("summary") or {}).get("findings"),
            "top_processes": recorder.get("top_processes"),
            "event_log_errors": recorder.get("event_log_errors"),
            "similar_past_tickets": [
                {"error_code": s["error_code"], "status": s["status"], "notes": s["notes"]}
                for s in insights.similar_tickets(c, row, user["tenants"])
            ],
            "current_notes": row["tech_notes"],
        }
    text = insights.llm_next_step(payload)  # network call happens outside the DB transaction
    if text is None:
        return {"text": None, "message": "LLM not configured. Set DESKBRIDGE_LLM_API_KEY on the server to enable this."}
    return {"text": text, "message": None}


def audit_list(user, limit=200):
    _require(user, "it_team")
    with db() as c:
        rows = c.execute(
            f"""SELECT a.* FROM audit a LEFT JOIN tickets t ON t.id = a.ticket_id
                WHERE t.tenant IN ({_marks(user['tenants'])}) OR a.actor = ?
                ORDER BY a.id DESC LIMIT ?""",
            [*user["tenants"], user["username"], limit],
        ).fetchall()
    return {"events": [
        {"ts": r["ts"], "actor": r["actor"], "role": r["role"], "event": r["event"],
         "ticket_id": fmt_id(r["ticket_id"]) if r["ticket_id"] else "", "detail": r["detail"] or ""}
        for r in rows
    ]}


def analytics(user):
    _require(user, "it_team")
    tenants = user["tenants"]
    with db() as c:
        rows = c.execute(f"SELECT * FROM tickets WHERE tenant IN ({_marks(tenants)})", tenants).fetchall()
        open_incidents = c.execute(
            f"SELECT COUNT(*) n FROM incidents WHERE status='Open' AND tenant IN ({_marks(tenants)})", tenants
        ).fetchone()["n"]
        cmds = c.execute(
            f"""SELECT cmd.action, cmd.status, cmd.verification_json FROM commands cmd
                JOIN tickets t ON t.id = cmd.ticket_id WHERE t.tenant IN ({_marks(tenants)})""",
            tenants,
        ).fetchall()
    total = len(rows)
    awaiting = sum(1 for r in rows if r["status"] == config.STATUS_PENDING_SELF)
    self_fixed = sum(1 for r in rows if r["status"] == "Resolved (Self-Service)")
    it_rows = [r for r in rows if r["status"] != config.STATUS_PENDING_SELF and r["status"] != "Resolved (Self-Service)"]
    resolved_it = [r for r in it_rows if r["status"] == "Resolved"]
    minutes = [
        (parse(r["resolved_at"]) - parse(r["created_at"])).total_seconds() / 60
        for r in resolved_it if r["resolved_at"]
    ]
    sla_states = Counter(_sla(r)[0] for r in it_rows)
    pb = {}
    for r in cmds:
        if r["status"] in ("success", "error"):
            s = pb.setdefault(r["action"], {"runs": 0, "fixed": 0})
            s["runs"] += 1
            if json.loads(r["verification_json"] or "{}").get("improved"):
                s["fixed"] += 1
    decided = total - awaiting
    return {
        "total": total,
        "awaiting_confirmation": awaiting,
        "self_service_resolved": self_fixed,
        "deflection_rate": round(100 * self_fixed / decided, 1) if decided else 0.0,
        "reached_it": len(it_rows),
        "open": sum(1 for r in it_rows if r["status"] == "Open"),
        "escalated": sum(1 for r in it_rows if r["status"] == "Escalated"),
        "resolved_by_it": len(resolved_it),
        "mttr_minutes": round(sum(minutes) / len(minutes), 1) if minutes else None,
        "sla": {"met": sla_states["met"], "breached": sla_states["breached"],
                "at_risk": sla_states["at_risk"], "ok": sla_states["ok"]},
        "open_incidents": open_incidents,
        "by_category": Counter(r["itil_category"] for r in it_rows).most_common(),
        "by_error_code": Counter(r["error_code"] for r in it_rows).most_common(),
        "playbooks": pb,
    }
