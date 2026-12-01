"""Client-side remote agent.

Long-polls the broker (outbound HTTPS only), asks the user for consent for every action, runs the
allow-listed playbook locally and reports the result together with before/after verification.
"""
import socket
import threading
import time
from urllib.parse import quote

import diagnostics
from api_client import ServerError
from playbooks import PLAYBOOKS, execute_playbook


class RemoteAgent(threading.Thread):
    def __init__(self, api, ask_consent, on_event):
        super().__init__(daemon=True)
        self.api = api
        self.ask_consent = ask_consent  # (tech_label, playbook, cmd) -> bool; may block on the UI
        self.on_event = on_event        # (message) -> None
        self.active = threading.Event()  # polling only happens while a remote session is armed
        self._stop_flag = threading.Event()
        self.hostname = socket.gethostname()

    def stop(self):
        self._stop_flag.set()
        self.active.clear()

    def run(self):
        while not self._stop_flag.is_set():
            if not self.active.wait(timeout=1):
                continue
            try:
                resp = self.api.get(f"/api/agent/poll?hostname={quote(self.hostname)}", timeout=35)
            except ServerError as e:
                if e.status == 401:
                    self.on_event("session expired - sign in again")
                    self.active.clear()
                self._stop_flag.wait(5)
                continue
            cmd = resp.get("command")
            if cmd and self.active.is_set():
                self.handle(cmd)

    def _post(self, cid, approved, ok, output, verification=None):
        try:
            self.api.post(f"/api/agent/result/{cid}", {
                "approved": approved, "ok": ok, "output": output, "verification": verification,
            })
        except ServerError as e:
            self.on_event(f"could not report result: {e.message}")

    def handle(self, cmd):
        cid, action = cmd["id"], cmd["action"]
        if action == "PING":
            self._post(cid, True, True, "Handshake verified with client.")
            self.on_event("technician handshake OK")
            return
        pb = PLAYBOOKS.get(action)
        if not pb:
            self._post(cid, False, False, "Playbook not available on this client.")
            return
        tech = f"{cmd.get('tech_name')} - {cmd.get('tech_org')}"
        if not self.ask_consent(tech, pb, cmd):
            self._post(cid, False, False, "Client declined permission.")
            self.on_event(f"you declined '{pb['name']}'")
            return
        self.on_event(f"running '{pb['name']}'...")
        before = diagnostics.run_system_diagnostics()
        ok, output = execute_playbook(action)
        time.sleep(2)  # let the network/service settle before re-checking
        after = diagnostics.run_system_diagnostics()
        verification = diagnostics.compare_reports(before, after)
        self._post(cid, True, ok, output, verification)
        self.on_event(f"'{pb['name']}' {'finished' if ok else 'failed'} "
                      f"({verification['before_code']} -> {verification['after_code']})")
