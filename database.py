"""SQLite storage layer: schema, users, sessions and the audit trail.

All timestamps are stored in UTC as 'YYYY-MM-DD HH:MM:SS' (sorts correctly as text).
"""
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import config
from security import hash_password, new_token, token_digest, verify_password

TS_FMT = "%Y-%m-%d %H:%M:%S"


def utcnow():
    return datetime.now(timezone.utc)


def fmt(dt):
    return dt.strftime(TS_FMT)


def now_str():
    return fmt(utcnow())


def parse(s):
    return datetime.strptime(s, TS_FMT).replace(tzinfo=timezone.utc)


def fmt_id(i):
    return f"DB-{int(i):05d}"


def connect():
    conn = sqlite3.connect(config.DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


@contextmanager
def db():
    conn = connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('client', 'it_team')),
    full_name TEXT NOT NULL,
    org TEXT NOT NULL,
    tenant TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tenant_access (
    username TEXT NOT NULL,
    tenant TEXT NOT NULL,
    PRIMARY KEY (username, tenant)
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tickets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant TEXT NOT NULL,
    created_at TEXT NOT NULL,
    resolved_at TEXT,
    client_username TEXT NOT NULL,
    hostname TEXT NOT NULL,
    os_info TEXT,
    error_code TEXT NOT NULL,
    itil_category TEXT NOT NULL,
    priority TEXT NOT NULL,
    technical_summary TEXT NOT NULL,
    ai_plain_explanation TEXT NOT NULL,
    support_mode TEXT NOT NULL,
    status TEXT NOT NULL,
    assigned_tier TEXT NOT NULL,
    tech_notes TEXT DEFAULT '',
    sla_due TEXT,
    telemetry_json TEXT,
    recorder_json TEXT,
    incident_id INTEGER,
    pin_hash TEXT,
    pin_expires_at TEXT,
    pin_attempts INTEGER NOT NULL DEFAULT 0,
    remote_unlocked_until TEXT,
    remote_unlocked_by TEXT,
    remote_revoked INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_tickets_tenant ON tickets(tenant);
CREATE INDEX IF NOT EXISTS idx_tickets_code ON tickets(error_code, created_at);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant TEXT NOT NULL,
    error_code TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    eta_text TEXT DEFAULT '',
    client_message TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS commands (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id INTEGER NOT NULL,
    tech_username TEXT NOT NULL,
    action TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    delivered_at TEXT,
    finished_at TEXT,
    output TEXT,
    verification_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_commands_ticket ON commands(ticket_id, status);

CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    role TEXT NOT NULL,
    event TEXT NOT NULL,
    ticket_id INTEGER,
    detail TEXT
);
"""


def init_db():
    conn = connect()
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(SCHEMA)
        conn.commit()
    finally:
        conn.close()


def audit(c, actor, role, event, ticket_id=None, detail=""):
    c.execute(
        "INSERT INTO audit (ts, actor, role, event, ticket_id, detail) VALUES (?,?,?,?,?,?)",
        (now_str(), actor, role, event, ticket_id, (detail or "")[:500]),
    )


# --------------------------------------------------------------------------- users
def create_user(username, password, role, full_name, org, tenant, access=None):
    if role not in ("client", "it_team"):
        raise ValueError("role must be 'client' or 'it_team'")
    if len(password) < 8:
        raise ValueError("password must be at least 8 characters")
    with db() as c:
        c.execute(
            "INSERT OR REPLACE INTO users (username, password_hash, role, full_name, org, tenant) "
            "VALUES (?,?,?,?,?,?)",
            (username, hash_password(password), role, full_name, org, tenant),
        )
        c.execute("DELETE FROM tenant_access WHERE username=?", (username,))
        if role == "it_team":
            for t in access or [tenant]:
                c.execute("INSERT INTO tenant_access (username, tenant) VALUES (?,?)", (username, t))


DEMO_USERS = [
    ("client1", "pass1234", "client", "Thato Dintso", "Finance Dept", "acme", None),
    ("client2", "pass1234", "client", "Lerato Nkosi", "Operations", "globex", None),
    ("tech1", "admin1234", "it_team", "Naledi Khumalo", "Internal IT - Tier 1", "acme", ["acme"]),
    ("msp_tech", "msp12345", "it_team", "Sipho Mokoena", "Apex IT Solutions (Outsourced MSP)", "apex",
     ["acme", "globex"]),
]


def seed_demo():
    """Creates demo accounts. DEMO ONLY - never run this on a real deployment."""
    for u in DEMO_USERS:
        create_user(*u)
    return [(u[0], u[1], u[2]) for u in DEMO_USERS]


_DUMMY_HASH = None


def authenticate(username, password):
    """Returns the user dict (without hash) or None. Runs a dummy hash for unknown users
    so response time doesn't reveal which usernames exist."""
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_password("dummy-password")
    with db() as c:
        row = c.execute("SELECT * FROM users WHERE username=?", (username.strip(),)).fetchone()
    ok = verify_password(password, row["password_hash"] if row else _DUMMY_HASH)
    if not (row and ok):
        return None
    user = dict(row)
    user.pop("password_hash")
    return user


# ------------------------------------------------------------------------ sessions
def create_session(username):
    token = new_token()
    exp = fmt(utcnow() + timedelta(hours=config.SESSION_HOURS))
    with db() as c:
        c.execute("DELETE FROM sessions WHERE expires_at < ?", (now_str(),))
        c.execute(
            "INSERT INTO sessions (token_hash, username, expires_at) VALUES (?,?,?)",
            (token_digest(token), username, exp),
        )
    return token


def delete_session(token):
    with db() as c:
        c.execute("DELETE FROM sessions WHERE token_hash=?", (token_digest(token),))


def user_from_token(token):
    if not token:
        return None
    with db() as c:
        row = c.execute(
            "SELECT u.* FROM sessions s JOIN users u ON u.username = s.username "
            "WHERE s.token_hash=? AND s.expires_at>?",
            (token_digest(token), now_str()),
        ).fetchone()
        if not row:
            return None
        user = dict(row)
        user.pop("password_hash")
        if user["role"] == "client":
            user["tenants"] = [user["tenant"]]
        else:
            user["tenants"] = [
                r["tenant"]
                for r in c.execute("SELECT tenant FROM tenant_access WHERE username=?", (user["username"],))
            ]
        return user
