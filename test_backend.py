"""Backend tests (standard library only):  python -m unittest -v test_backend"""
import os
import tempfile
import threading
import time
import unittest

os.environ["DESKBRIDGE_PBKDF2_ITERS"] = "1000"  # fast hashing for tests; must be set before imports

import config  # noqa: E402
import database  # noqa: E402
import service  # noqa: E402
from api_client import ApiClient, ServerError  # noqa: E402
from service import ApiError  # noqa: E402

config.POLL_WAIT_SECONDS = 1


def report(host="PC-01", code="NET-DNS-204", priority="P2 - High"):
    return {
        "hostname": host, "os_info": "Windows 11", "timestamp": "2026-01-01 10:00:00",
        "telemetry": {"internet_connected": True},
        "diagnosis": {"error_code": code, "itil_category": "Network & Connectivity", "priority": priority,
                      "summary": "test summary", "can_self_fix": True, "self_fix_steps": []},
    }


def verification(improved=True):
    return {"before_code": "NET-DNS-204", "after_code": "SYS-OK-000" if improved else "NET-DNS-204",
            "before_priority": "P2 - High", "after_priority": "P4 - Low" if improved else "P2 - High",
            "improved": improved}


class Base(unittest.TestCase):
    def setUp(self):
        fd, self.path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        config.DB_PATH = self.path
        database.init_db()
        database.seed_demo()
        service.reset_login_throttle()
        self.client1 = self.user("client1", "pass1234")
        self.client2 = self.user("client2", "pass1234")
        self.tech1 = self.user("tech1", "admin1234")
        self.msp = self.user("msp_tech", "msp12345")

    def tearDown(self):
        for suffix in ("", "-wal", "-shm"):
            try:
                os.remove(self.path + suffix)
            except OSError:
                pass

    @staticmethod
    def user(name, pw):
        return database.user_from_token(service.login(name, pw)["token"])

    def remote_ticket(self, host="PC-01"):
        res = service.create_ticket(self.client1, {"report": report(host), "support_mode": "Remote Access (Authorized)"})
        return res["ticket_id"], res["remote_pin"]


class AuthTests(Base):
    def test_wrong_password_and_lockout(self):
        for _ in range(config.LOGIN_MAX_FAILURES):
            with self.assertRaises(ApiError) as cm:
                service.login("client1", "wrong-password")
            self.assertEqual(cm.exception.status, 401)
        with self.assertRaises(ApiError) as cm:
            service.login("client1", "pass1234")  # correct password, but locked out
        self.assertEqual(cm.exception.status, 429)

    def test_passwords_are_hashed(self):
        with database.db() as c:
            stored = c.execute("SELECT password_hash FROM users WHERE username='client1'").fetchone()[0]
        self.assertTrue(stored.startswith("pbkdf2$"))
        self.assertNotIn("pass1234", stored)


class TenantTests(Base):
    def test_scoping(self):
        a = service.create_ticket(self.client1, {"report": report("A"), "support_mode": "Walk-In IT Support"})
        b = service.create_ticket(self.client2, {"report": report("B"), "support_mode": "Walk-In IT Support"})
        ids = lambda u: {t["ticket_id"] for t in service.list_tickets(u)["tickets"]}
        self.assertEqual(ids(self.tech1), {a["ticket_id"]})
        self.assertEqual(ids(self.msp), {a["ticket_id"], b["ticket_id"]})
        with self.assertRaises(ApiError) as cm:
            service.get_ticket(self.tech1, b["ticket_id"])
        self.assertEqual(cm.exception.status, 404)
        with self.assertRaises(ApiError):
            service.get_ticket(self.client1, b["ticket_id"])

    def test_role_checks(self):
        with self.assertRaises(ApiError):
            service.create_ticket(self.tech1, {"report": report(), "support_mode": "Walk-In IT Support"})
        with self.assertRaises(ApiError):
            service.list_incidents(self.client1)


class IncidentTests(Base):
    def test_detect_and_link(self):
        for i in range(2):
            r = service.create_ticket(self.client1, {"report": report(f"PC-{i}"), "support_mode": "Walk-In IT Support"})
            self.assertIsNone(r["incident"])
        r = service.create_ticket(self.client1, {"report": report("PC-2"), "support_mode": "Walk-In IT Support"})
        self.assertIsNotNone(r["incident"])
        iid = r["incident"]["id"]
        r4 = service.create_ticket(self.client1, {"report": report("PC-3"), "support_mode": "Walk-In IT Support"})
        self.assertEqual(r4["incident"]["id"], iid)
        inc = service.list_incidents(self.tech1)["incidents"][0]
        self.assertEqual(inc["ticket_count"], 4)
        self.assertEqual(len(service.active_incidents(self.client1)["incidents"]), 1)
        out = service.resolve_incident(self.tech1, iid, {"resolve_linked": True, "note": "DNS server restarted"})
        self.assertEqual(out["tickets_resolved"], 4)
        self.assertEqual(service.active_incidents(self.client1)["incidents"], [])

    def test_other_tenant_not_counted(self):
        for i in range(2):
            service.create_ticket(self.client1, {"report": report(f"PC-{i}"), "support_mode": "Walk-In IT Support"})
        r = service.create_ticket(self.client2, {"report": report("X"), "support_mode": "Walk-In IT Support"})
        self.assertIsNone(r["incident"])


class SelfServiceTests(Base):
    def test_confirm_fixed(self):
        r = service.create_ticket(self.client1, {"report": report(), "support_mode": "Self-Troubleshoot"})
        self.assertEqual(service.list_tickets(self.tech1)["tickets"], [])  # hidden until it needs IT
        service.confirm_self_service(self.client1, r["ticket_id"], {"fixed": True})
        a = service.analytics(self.tech1)
        self.assertEqual(a["self_service_resolved"], 1)
        self.assertEqual(a["deflection_rate"], 100.0)

    def test_confirm_not_fixed_goes_to_it_queue_with_sla(self):
        r = service.create_ticket(self.client1, {"report": report(), "support_mode": "Self-Troubleshoot"})
        res = service.confirm_self_service(self.client1, r["ticket_id"],
                                           {"fixed": False, "support_mode": "Remote Access (Authorized)"})
        self.assertIsNotNone(res["remote_pin"])
        t = service.list_tickets(self.tech1)["tickets"][0]
        self.assertEqual(t["status"], "Open")
        self.assertEqual(t["sla_state"], "ok")
        with self.assertRaises(ApiError):  # can't confirm twice
            service.confirm_self_service(self.client1, r["ticket_id"], {"fixed": True})


class RemoteFlowTests(Base):
    def test_full_flow_with_verification(self):
        tid, pin = self.remote_ticket("PC-01")
        with self.assertRaises(ApiError) as cm:  # not unlocked yet
            service.queue_command(self.tech1, {"ticket_id": tid, "action": "FLUSH_DNS"})
        self.assertEqual(cm.exception.status, 403)
        with self.assertRaises(ApiError) as cm:
            service.unlock_remote(self.tech1, tid, "000000" if pin != "000000" else "111111")
        self.assertEqual(cm.exception.status, 403)
        service.unlock_remote(self.tech1, tid, pin)
        cmd = service.queue_command(self.tech1, {"ticket_id": tid, "action": "FLUSH_DNS"})["command_id"]
        with self.assertRaises(ApiError) as cm:  # one action at a time
            service.queue_command(self.tech1, {"ticket_id": tid, "action": "RENEW_IP"})
        self.assertEqual(cm.exception.status, 409)

        self.assertIsNone(service.agent_poll(self.client1, "SOME-OTHER-PC")["command"])  # wrong host
        got = service.agent_poll(self.client1, "PC-01")["command"]
        self.assertEqual(got["id"], cmd)
        self.assertEqual(got["action"], "FLUSH_DNS")
        service.post_result(self.client1, cmd, {"approved": True, "ok": True, "output": "done",
                                                "verification": verification(True)})
        c = service.get_command(self.tech1, cmd)
        self.assertEqual(c["status"], "success")
        self.assertTrue(c["verification"]["improved"])

        service.resolve_ticket(self.tech1, tid, "flushed dns", command_id=cmd)
        d = service.get_ticket(self.tech1, tid)
        self.assertEqual(d["status"], "Resolved")
        self.assertIn("Verified after FLUSH_DNS", d["tech_notes"])
        self.assertFalse(d["remote_enabled"])

    def test_client_decline(self):
        tid, pin = self.remote_ticket()
        service.unlock_remote(self.tech1, tid, pin)
        cmd = service.queue_command(self.tech1, {"ticket_id": tid, "action": "RENEW_IP"})["command_id"]
        service.agent_poll(self.client1, "PC-01")
        service.post_result(self.client1, cmd, {"approved": False, "ok": False, "output": "declined"})
        self.assertEqual(service.get_command(self.tech1, cmd)["status"], "declined")

    def test_pin_lockout(self):
        tid, pin = self.remote_ticket()
        wrong = "999999" if pin != "999999" else "888888"
        for _ in range(config.PIN_MAX_ATTEMPTS):
            with self.assertRaises(ApiError):
                service.unlock_remote(self.tech1, tid, wrong)
        with self.assertRaises(ApiError) as cm:  # correct code no longer accepted
            service.unlock_remote(self.tech1, tid, pin)
        self.assertEqual(cm.exception.status, 429)
        # client can issue a fresh code
        new = service.request_remote(self.client1, tid)["remote_pin"]
        service.unlock_remote(self.tech1, tid, new)

    def test_pin_expiry(self):
        tid, pin = self.remote_ticket()
        with database.db() as c:
            c.execute("UPDATE tickets SET pin_expires_at='2000-01-01 00:00:00'")
        with self.assertRaises(ApiError) as cm:
            service.unlock_remote(self.tech1, tid, pin)
        self.assertEqual(cm.exception.status, 410)

    def test_revoke_blocks_everything(self):
        tid, pin = self.remote_ticket()
        service.unlock_remote(self.tech1, tid, pin)
        cmd = service.queue_command(self.tech1, {"ticket_id": tid, "action": "FLUSH_DNS"})["command_id"]
        service.revoke_remote(self.client1, tid)
        self.assertIsNone(service.agent_poll(self.client1, "PC-01")["command"])
        self.assertEqual(service.get_command(self.tech1, cmd)["status"], "expired")
        with self.assertRaises(ApiError):
            service.queue_command(self.tech1, {"ticket_id": tid, "action": "FLUSH_DNS"})

    def test_unknown_playbook_rejected(self):
        tid, pin = self.remote_ticket()
        service.unlock_remote(self.tech1, tid, pin)
        with self.assertRaises(ApiError) as cm:
            service.queue_command(self.tech1, {"ticket_id": tid, "action": "FORMAT_C"})
        self.assertEqual(cm.exception.status, 400)

    def test_other_tech_cannot_use_unlock(self):
        tid, pin = self.remote_ticket()
        service.unlock_remote(self.tech1, tid, pin)
        with self.assertRaises(ApiError) as cm:
            service.queue_command(self.msp, {"ticket_id": tid, "action": "FLUSH_DNS"})
        self.assertEqual(cm.exception.status, 403)


class InsightTests(Base):
    def test_sla_breach_and_history(self):
        r = service.create_ticket(self.client1, {"report": report("PC-9"), "support_mode": "Walk-In IT Support"})
        with database.db() as c:
            c.execute("UPDATE tickets SET sla_due='2000-01-01 00:00:00'")
        self.assertEqual(service.list_tickets(self.tech1)["tickets"][0]["sla_state"], "breached")

        # a verified fix on an older ticket makes FLUSH_DNS the data-backed suggestion
        tid, pin = self.remote_ticket("PC-1")
        service.unlock_remote(self.tech1, tid, pin)
        cmd = service.queue_command(self.tech1, {"ticket_id": tid, "action": "FLUSH_DNS"})["command_id"]
        service.agent_poll(self.client1, "PC-1")
        service.post_result(self.client1, cmd, {"approved": True, "ok": True, "output": "ok",
                                                "verification": verification(True)})
        service.resolve_ticket(self.tech1, tid, "fixed by flush", command_id=cmd)
        d = service.get_ticket(self.tech1, r["ticket_id"])
        self.assertEqual(d["suggestion"]["playbook"], "FLUSH_DNS")
        self.assertIn("1/1", d["suggestion"]["reason"])
        self.assertTrue(any("fixed by flush" in s["notes"] for s in d["similar"]))
        a = service.analytics(self.tech1)
        self.assertEqual(a["playbooks"]["FLUSH_DNS"], {"runs": 1, "fixed": 1})
        events = {e["event"] for e in service.audit_list(self.tech1)["events"]}
        self.assertTrue({"login", "ticket_created", "remote_unlocked", "command_queued", "ticket_resolved"} <= events)

    def test_llm_not_configured(self):
        os.environ.pop("DESKBRIDGE_LLM_API_KEY", None)
        r = service.create_ticket(self.client1, {"report": report(), "support_mode": "Walk-In IT Support"})
        out = service.ai_next_step(self.tech1, r["ticket_id"])
        self.assertIsNone(out["text"])


class HttpSmokeTests(Base):
    def setUp(self):
        super().setUp()
        import server
        self.srv = server.make_server("127.0.0.1", 0)
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()
        self.api = ApiClient(f"http://127.0.0.1:{self.srv.server_address[1]}")

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        super().tearDown()

    def test_roundtrip(self):
        self.assertEqual(self.api.get("/api/health")["status"], "ok")
        with self.assertRaises(ServerError) as cm:
            self.api.get("/api/tickets")
        self.assertEqual(cm.exception.status, 401)
        self.api.token = self.api.post("/api/login", {"username": "client1", "password": "pass1234"})["token"]
        res = self.api.post("/api/tickets", {"report": report("HTTP-PC"), "support_mode": "Walk-In IT Support"})
        self.assertTrue(res["ticket_id"].startswith("DB-"))
        with self.assertRaises(ServerError) as cm:  # a client can't use technician endpoints
            self.api.get("/api/analytics")
        self.assertEqual(cm.exception.status, 403)

        tech = ApiClient(self.api.base)
        tech.token = tech.post("/api/login", {"username": "tech1", "password": "admin1234"})["token"]
        tickets = tech.get("/api/tickets")["tickets"]
        self.assertEqual(tickets[0]["hostname"], "HTTP-PC")
        detail = tech.get(f"/api/tickets/{tickets[0]['ticket_id']}")
        self.assertIn("suggestion", detail)
        tech.post("/api/logout")
        with self.assertRaises(ServerError) as cm:
            tech.get("/api/tickets")
        self.assertEqual(cm.exception.status, 401)

    def test_bad_input(self):
        self.api.token = self.api.post("/api/login", {"username": "client1", "password": "pass1234"})["token"]
        with self.assertRaises(ServerError) as cm:
            self.api.post("/api/tickets", {"report": {}, "support_mode": "Walk-In IT Support"})
        self.assertEqual(cm.exception.status, 400)
        with self.assertRaises(ServerError) as cm:
            self.api.get("/api/tickets/not-a-ticket")
        self.assertEqual(cm.exception.status, 400)
        with self.assertRaises(ServerError) as cm:
            self.api.get("/api/nope")
        self.assertEqual(cm.exception.status, 404)


if __name__ == "__main__":
    unittest.main(verbosity=2)
