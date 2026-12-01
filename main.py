"""DeskBridge desktop app: Client Portal + IT Operations Console.

All network calls run on worker threads; results are handed back to the Tk thread through a queue,
so the window never freezes (and Tk is never touched from another thread).
"""
import csv
import queue
import threading
import time
import tkinter as tk
from datetime import datetime, timezone
from tkinter import messagebox, ttk

import config
from agent import RemoteAgent
from api_client import ApiClient, ServerError
from diagnostics import run_system_diagnostics
from recorder import FlightRecorder

BG, CARD, TERM = "#12161f", "#1c2230", "#0d1117"
FG, BLUE, GREEN, AMBER, RED, GREY = "#e6edf3", "#58a6ff", "#7ee787", "#d29922", "#f85149", "#8b949e"
TS_FMT = "%Y-%m-%d %H:%M:%S"


def to_local(ts):
    if not ts:
        return "-"
    try:
        return datetime.strptime(ts, TS_FMT).replace(tzinfo=timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return ts


def sla_text(t):
    state, left = t.get("sla_state"), t.get("sla_minutes_left")
    if state == "ok":
        return f"{left // 60}h {left % 60:02d}m left"
    if state == "at_risk":
        return f"AT RISK - {left}m left"
    if state == "breached":
        return "BREACHED"
    if state == "met":
        return "Met"
    return "-"


def verification_text(v):
    if not v:
        return ""
    mark = "IMPROVED" if v.get("improved") else "no change"
    return (f"VERIFICATION: {v['before_code']} ({v['before_priority']}) -> "
            f"{v['after_code']} ({v['after_priority']})  [{mark}]")


class DeskBridgeApp:
    def __init__(self, root):
        self.root = root
        root.title("DeskBridge - Unified IT Support, Diagnostics & Remote Remediation")
        root.geometry("1120x780")
        root.minsize(980, 680)
        root.configure(bg=BG)
        root.protocol("WM_DELETE_WINDOW", self.on_close)

        self.api = ApiClient()
        self.ui_queue = queue.Queue()
        self.screen_gen = 0
        self.current_user = None
        self.recorder = FlightRecorder()
        self.agent = None

        # client state
        self.last_report = None
        self.last_recorder = None
        self.last_ticket_id = None
        self.remote_ticket_id = None
        self.pending_ticket_id = None
        self.active_incidents = []
        self.scanning = False
        # IT state
        self.tickets_cache = {}
        self.detail_id = None
        self.proof = None  # (ticket_id, command_id) of the last verified-improved fix

        self.setup_styles()
        self.root.after(100, self._drain_queue)
        self.show_login_screen()

    # ------------------------------------------------------------------ infrastructure
    def setup_styles(self):
        s = ttk.Style()
        s.theme_use("clam")
        s.configure("TFrame", background=BG)
        s.configure("Card.TFrame", background=CARD, relief="flat")
        s.configure("TLabel", background=BG, foreground=FG, font=("Segoe UI", 10))
        s.configure("Card.TLabel", background=CARD, foreground=FG, font=("Segoe UI", 10))
        s.configure("Header.TLabel", background=BG, foreground=BLUE, font=("Segoe UI", 16, "bold"))
        s.configure("Sub.TLabel", background=BG, foreground=GREY, font=("Segoe UI", 9))
        s.configure("Pin.TLabel", background=CARD, foreground=GREEN, font=("Consolas", 11, "bold"))
        s.configure("Alert.TLabel", background=CARD, foreground=AMBER, font=("Segoe UI", 10, "bold"))
        s.configure("Danger.TLabel", background=BG, foreground=RED, font=("Segoe UI", 9, "bold"))
        s.configure("Accent.TButton", font=("Segoe UI", 10, "bold"), padding=6)
        s.configure("Treeview", background=CARD, foreground=FG, fieldbackground=CARD, rowheight=26)
        s.configure("Treeview.Heading", background="#262f42", foreground=BLUE, font=("Segoe UI", 9, "bold"))
        s.configure("TNotebook", background=BG)

    def clear_screen(self):
        self.screen_gen += 1
        self.root.unbind_all("<Control-period>")
        for w in self.root.winfo_children():
            w.destroy()

    def _drain_queue(self):
        try:
            while True:
                fn = self.ui_queue.get_nowait()
                try:
                    fn()
                except tk.TclError:
                    pass  # widget was destroyed while the request was in flight
        except queue.Empty:
            pass
        self.root.after(100, self._drain_queue)

    def run_async(self, work, done=None, fail=None):
        def runner():
            try:
                result = work()
            except Exception as e:  # ServerError or anything unexpected
                self.ui_queue.put(lambda err=e: (fail or self._handle_error)(err))
            else:
                if done:
                    self.ui_queue.put(lambda: done(result))
        threading.Thread(target=runner, daemon=True).start()

    def _handle_error(self, e, quiet=False):
        if getattr(e, "status", None) == 401 and self.current_user:
            self.current_user = None
            self.api.token = None
            messagebox.showwarning("Session expired", "Please sign in again.")
            self.show_login_screen()
            return
        if not quiet:
            messagebox.showerror("DeskBridge", str(e))

    def quiet(self, e):
        self._handle_error(e, quiet=True)

    def every(self, ms, fn):
        gen = self.screen_gen

        def tick():
            if gen != self.screen_gen:
                return
            fn()
            self.root.after(ms, tick)
        self.root.after(ms, tick)

    @staticmethod
    def set_text(widget, text):
        widget.config(state="normal")
        widget.delete("1.0", tk.END)
        widget.insert("1.0", text)
        widget.config(state="disabled")

    @staticmethod
    def make_term(parent, height, fg=GREEN, font_size=9):
        return tk.Text(parent, height=height, bg=TERM, fg=fg, font=("Consolas", font_size),
                       relief="flat", padx=10, pady=8, wrap="word")

    def on_close(self):
        self._teardown_session()
        self.root.destroy()

    def _teardown_session(self):
        if self.agent:
            self.agent.stop()
            self.agent = None
        self.recorder.stop()
        if self.api.token:
            if self.current_user and self.current_user["role"] == "client" and self.remote_ticket_id:
                try:
                    self.api.post(f"/api/tickets/{self.remote_ticket_id}/remote/revoke", {}, timeout=3)
                except ServerError:
                    pass
            try:
                self.api.post("/api/logout", {}, timeout=3)
            except ServerError:
                pass
        self.api.token = None
        self.current_user = None
        self.remote_ticket_id = None
        self.pending_ticket_id = None

    def logout(self):
        self._teardown_session()
        self.show_login_screen()

    # ------------------------------------------------------------------------ login
    def show_login_screen(self):
        self.clear_screen()
        box = ttk.Frame(self.root)
        box.place(relx=0.5, rely=0.5, anchor="center")
        ttk.Label(box, text="DeskBridge", style="Header.TLabel").pack(pady=(0, 4))
        ttk.Label(box, text="Automated triage, ITIL help desk & consent-gated remote support",
                  style="Sub.TLabel").pack(pady=(0, 18))
        card = ttk.Frame(box, style="Card.TFrame", padding=24)
        card.pack()
        ttk.Label(card, text="Username:", style="Card.TLabel").grid(row=0, column=0, sticky="w", pady=6)
        self.user_entry = ttk.Entry(card, width=28, font=("Segoe UI", 10))
        self.user_entry.grid(row=0, column=1, pady=6, padx=(10, 0))
        ttk.Label(card, text="Password:", style="Card.TLabel").grid(row=1, column=0, sticky="w", pady=6)
        self.pass_entry = ttk.Entry(card, width=28, show="*", font=("Segoe UI", 10))
        self.pass_entry.grid(row=1, column=1, pady=6, padx=(10, 0))
        self.login_btn = ttk.Button(card, text="Sign In", style="Accent.TButton", command=self.handle_login)
        self.login_btn.grid(row=2, column=0, columnspan=2, pady=(16, 4), sticky="ew")
        self.pass_entry.bind("<Return>", lambda e: self.handle_login())
        self.user_entry.bind("<Return>", lambda e: self.pass_entry.focus_set())
        self.user_entry.focus_set()
        ttk.Label(box, text=f"Server: {self.api.base}", style="Sub.TLabel").pack(pady=(14, 0))
        if self.api.is_insecure():
            ttk.Label(box, text="WARNING: this server connection is not encrypted (HTTP).",
                      style="Danger.TLabel").pack(pady=(4, 0))

    def handle_login(self):
        username, password = self.user_entry.get().strip(), self.pass_entry.get()
        if not username or not password:
            messagebox.showwarning("Sign in", "Enter your username and password.")
            return
        self.login_btn.config(state="disabled")

        def done(res):
            self.api.token = res["token"]
            self.current_user = res["user"]
            if self.current_user["role"] == "client":
                self.show_client_dashboard()
            else:
                self.show_it_dashboard()

        def fail(e):
            self.login_btn.config(state="normal")
            messagebox.showerror("Login failed", str(e))

        self.run_async(lambda: self.api.post("/api/login", {"username": username, "password": password}),
                       done, fail)

    # ------------------------------------------------------------------ client portal
    def show_client_dashboard(self):
        self.clear_screen()
        self.last_report = self.last_recorder = None
        self.root.bind_all("<Control-period>", lambda e: self.trigger_client_scan())
        self.recorder.start()
        self.agent = RemoteAgent(self.api, self.ask_consent, self.on_agent_event)
        self.agent.start()
        u = self.current_user

        self.top_bar = ttk.Frame(self.root, padding=(16, 12))
        self.top_bar.pack(fill="x")
        ttk.Label(self.top_bar, text=f"Client Portal - {u['full_name']} ({u['org']})",
                  style="Header.TLabel").pack(side="left")
        ttk.Button(self.top_bar, text="Logout", command=self.logout).pack(side="right")

        self.incident_frame = ttk.Frame(self.root, style="Card.TFrame", padding=10)  # shown only when needed
        self.incident_label = ttk.Label(self.incident_frame, text="", style="Alert.TLabel", wraplength=1000)
        self.incident_label.pack(side="left")

        banner = ttk.Frame(self.root, style="Card.TFrame", padding=14)
        banner.pack(fill="x", padx=16, pady=6)
        ttk.Label(banner, text="Press  Ctrl + .  at any time (or click) to run an instant health scan "
                               "- the last 10 minutes of machine history are attached automatically.",
                  style="Card.TLabel").pack(side="left")
        ttk.Button(banner, text="Run Diagnostic Scan (Ctrl + .)", style="Accent.TButton",
                   command=self.trigger_client_scan).pack(side="right")

        pulse = ttk.Frame(self.root, style="Card.TFrame", padding=10)
        pulse.pack(fill="x", padx=16, pady=(0, 6))
        self.pulse_status_label = ttk.Label(
            pulse, text="Pulse Remote Shield: INACTIVE (no technician has access)", style="Pin.TLabel")
        self.pulse_status_label.pack(side="left")
        ttk.Button(pulse, text="Revoke Remote Access", command=self.revoke_remote_session).pack(side="right")
        self.new_code_btn = ttk.Button(pulse, text="New Session Code", command=self.request_new_code)
        self.new_code_btn.pack(side="right", padx=6)
        self.pulse_event_label = ttk.Label(self.root, text="", style="Sub.TLabel")
        self.pulse_event_label.pack(fill="x", padx=18)

        diag_frame = ttk.Frame(self.root, style="Card.TFrame", padding=14)
        diag_frame.pack(fill="both", expand=True, padx=16, pady=6)
        self.diag_output = self.make_term(diag_frame, 13, fg="#c9d1d9", font_size=10)
        self.diag_output.pack(fill="both", expand=True)
        self.set_text(self.diag_output, "System ready.\nPress Ctrl + . whenever you experience network drops, "
                                        "slowness or system errors.")

        self.action_bar = ttk.Frame(self.root, padding=(16, 10))
        self.action_bar.pack(fill="x")
        ttk.Label(self.action_bar, text="Choose Support Option:").pack(side="left", padx=(0, 8))
        self.support_choice = tk.StringVar(value="Self-Troubleshoot")
        ttk.Combobox(self.action_bar, textvariable=self.support_choice, values=config.SUPPORT_MODES,
                     state="readonly", width=28).pack(side="left", padx=4)
        ttk.Button(self.action_bar, text="Submit / Log Ticket", style="Accent.TButton",
                   command=self.submit_client_ticket).pack(side="right")

        # shown after a self-service ticket until the user confirms the result
        self.pending_frame = ttk.Frame(self.root, style="Card.TFrame", padding=10)
        self.pending_label = ttk.Label(self.pending_frame, text="", style="Card.TLabel")
        self.pending_label.pack(side="left")
        ttk.Button(self.pending_frame, text="Still broken - contact IT",
                   command=lambda: self.confirm_self_service(False)).pack(side="right", padx=4)
        self.escalate_choice = tk.StringVar(value="Remote Access (Authorized)")
        ttk.Combobox(self.pending_frame, textvariable=self.escalate_choice, values=config.IT_MODES,
                     state="readonly", width=26).pack(side="right", padx=4)
        ttk.Button(self.pending_frame, text="It's fixed", style="Accent.TButton",
                   command=lambda: self.confirm_self_service(True)).pack(side="right", padx=4)

        self.poll_incidents()
        self.every(30000, self.poll_incidents)

    def on_agent_event(self, msg):
        self.ui_queue.put(lambda: self.pulse_event_label.config(text=f"Pulse: {msg}"))

    def ask_consent(self, tech, pb, cmd):
        """Called from the agent thread: shows the consent dialog on the Tk thread and waits."""
        holder, done = {"ok": False}, threading.Event()

        def show():
            try:
                self.root.deiconify()
                self.root.lift()
                self.root.attributes("-topmost", True)
                self.root.after(500, lambda: self.root.attributes("-topmost", False))
                holder["ok"] = messagebox.askyesno(
                    "DeskBridge Pulse - Consent Request",
                    f"IT technician {tech}\nis requesting permission to run:\n\n"
                    f"Action: {pb['name']}\nRisk level: {pb['risk']}\nWhat it does: {pb['description']}\n\n"
                    "Do you approve this action on your PC?")
            finally:
                done.set()

        self.ui_queue.put(show)
        done.wait(timeout=110)
        return holder["ok"]

    def trigger_client_scan(self):
        if self.scanning or not self.current_user or self.current_user["role"] != "client":
            return
        self.scanning = True
        self.set_text(self.diag_output, "Scanning network, DNS, memory and storage... please wait...")

        def work():
            return run_system_diagnostics(), self.recorder.snapshot()

        def done(res):
            self.scanning = False
            self.last_report, self.last_recorder = res
            self.render_scan(*res)
            self.render_incident_banner()

        def fail(e):
            self.scanning = False
            self.set_text(self.diag_output, f"Scan failed: {e}")

        self.run_async(work, done, fail)

    def render_scan(self, report, snap):
        d, t = report["diagnosis"], report["telemetry"]
        ram = "n/a" if t["ram_usage_percent"] is None else f"{t['ram_usage_percent']}%"
        lat = "n/a" if t["latency_ms"] is None else f"{t['latency_ms']} ms"
        lines = [
            f"SCAN TIMESTAMP : {report['timestamp']}  |  HOST: {report['hostname']} ({report['os_info']})",
            f"TELEMETRY      : Internet={'OK' if t['internet_connected'] else 'DOWN'} ({lat}) | "
            f"DNS={'OK' if t['dns_working'] else 'FAIL'} | Disk free={t['disk_free_percent']}% "
            f"({t['disk_free_gb']} GB) | RAM={ram}",
            "-" * 80,
            f"ERROR CODE     : {d['error_code']}",
            f"ITIL CATEGORY  : {d['itil_category']}",
            f"PRIORITY       : {d['priority']}",
            f"DIAGNOSIS      : {d['summary']}",
            "-" * 80,
            f"FLIGHT RECORDER (last {snap['summary'].get('minutes', 0)} min):",
        ]
        lines += [f"  * {f}" for f in snap["summary"]["findings"]]
        if snap.get("top_processes"):
            lines.append("  Top memory apps: " + ", ".join(
                f"{p['name']} {p['mem_percent']}%" for p in snap["top_processes"][:3]))
        lines += ["-" * 80, "RECOMMENDED STEPS:"] + [f"  {s}" for s in d["self_fix_steps"]]
        self.set_text(self.diag_output, "\n".join(lines))
        self.support_choice.set("Self-Troubleshoot" if d["can_self_fix"] else "Remote Access (Authorized)")

    def poll_incidents(self):
        def done(res):
            self.active_incidents = res.get("incidents", [])
            self.render_incident_banner()
        self.run_async(lambda: self.api.get("/api/incidents/active"), done, self.quiet)

    def render_incident_banner(self):
        if not self.active_incidents:
            self.incident_frame.pack_forget()
            return
        code = self.last_report["diagnosis"]["error_code"] if self.last_report else None
        inc = next((i for i in self.active_incidents if i["error_code"] == code), self.active_incidents[0])
        text = f"KNOWN ISSUE: {inc['title']}. {inc['client_message']}"
        if inc["eta_text"]:
            text += f"  ETA: {inc['eta_text']}"
        if inc["error_code"] == code:
            text += "  This matches your scan - you don't need to log another ticket."
        self.incident_label.config(text=text)
        self.incident_frame.pack(fill="x", padx=16, pady=(0, 6), after=self.top_bar)

    def submit_client_ticket(self):
        if not self.last_report:
            messagebox.showwarning("Scan required", "Please press Ctrl + . or run a diagnostic scan first.")
            return
        mode = self.support_choice.get()
        body = {"report": self.last_report, "support_mode": mode, "recorder": self.last_recorder}
        self.run_async(lambda: self.api.post("/api/tickets", body), lambda r: self.after_ticket(r, mode))

    def after_ticket(self, res, mode):
        tid = res["ticket_id"]
        self.last_ticket_id = tid
        if mode == "Self-Troubleshoot":
            self.pending_ticket_id = tid
            self.pending_label.config(text=f"Ticket {tid} logged. Try the steps above, then tell us how it went:")
            self.pending_frame.pack(fill="x", padx=16, pady=6, before=self.action_bar)
            return
        self.finish_it_request(res, mode)

    def finish_it_request(self, res, mode):
        tid = res["ticket_id"]
        extra = ""
        if res.get("incident"):
            extra = (f"\n\nYour ticket was linked to a known incident: {res['incident']['title']}.\n"
                     f"{res['incident']['client_message']}")
        if mode == "Remote Access (Authorized)" and res.get("remote_pin"):
            self.enable_remote_ui(tid, res["remote_pin"], res["pin_expires_minutes"])
            messagebox.showinfo(
                "Remote session authorized",
                f"Ticket {tid} sent to IT Support.\n\nYour one-time session code:  {res['remote_pin']}\n"
                f"Read it to your technician (valid {res['pin_expires_minutes']} minutes). Keep this window "
                f"open: you approve every action they run." + extra)
        else:
            messagebox.showinfo("Ticket logged", f"Ticket {tid} was sent to the IT queue.\n"
                                                 f"Requested mode: {mode}" + extra)

    def confirm_self_service(self, fixed):
        tid = self.pending_ticket_id
        if not tid:
            return
        mode = None if fixed else self.escalate_choice.get()

        def done(res):
            self.pending_ticket_id = None
            self.pending_frame.pack_forget()
            if fixed:
                messagebox.showinfo("Great!", f"Ticket {tid} closed as resolved. Glad it's working again.")
            else:
                self.last_ticket_id = tid
                self.finish_it_request(res, mode)

        self.run_async(lambda: self.api.post(f"/api/tickets/{tid}/confirm", {"fixed": fixed, "support_mode": mode}),
                       done)

    def enable_remote_ui(self, ticket_id, pin, minutes):
        self.remote_ticket_id = ticket_id
        self.pulse_status_label.config(
            text=f"Pulse Remote Shield: LISTENING | {ticket_id} | Session code: {pin} (valid {minutes} min)")
        if self.agent:
            self.agent.active.set()

    def request_new_code(self):
        tid = self.last_ticket_id
        if not tid:
            messagebox.showinfo("No ticket", "Submit a ticket first.")
            return

        def done(res):
            self.enable_remote_ui(tid, res["remote_pin"], res["pin_expires_minutes"])
            messagebox.showinfo("New session code", f"Your new code for {tid}:  {res['remote_pin']}")

        self.run_async(lambda: self.api.post(f"/api/tickets/{tid}/remote/request", {}), done)

    def revoke_remote_session(self):
        tid = self.remote_ticket_id
        if self.agent:
            self.agent.active.clear()
        self.remote_ticket_id = None
        self.pulse_status_label.config(text="Pulse Remote Shield: INACTIVE (remote session revoked)")
        if tid:
            self.run_async(lambda: self.api.post(f"/api/tickets/{tid}/remote/revoke", {}),
                           lambda r: messagebox.showinfo("Access revoked", "Your remote session has been closed."))

    # ----------------------------------------------------------------- IT console
    def show_it_dashboard(self):
        self.clear_screen()
        self.tickets_cache, self.detail_id, self.proof = {}, None, None
        u = self.current_user
        top = ttk.Frame(self.root, padding=(16, 10))
        top.pack(fill="x")
        ttk.Label(top, text=f"IT Operations Console - {u['full_name']} ({u['org']})",
                  style="Header.TLabel").pack(side="left")
        ttk.Button(top, text="Logout", command=self.logout).pack(side="right")
        ttk.Label(top, text="Serving: " + ", ".join(u["tenants"]), style="Sub.TLabel").pack(side="right", padx=12)

        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=16, pady=(0, 14))
        self.build_queue_tab()
        self.build_incident_tab()
        self.build_pulse_tab()
        self.build_analytics_tab()
        self.build_audit_tab()
        self.notebook.bind("<<NotebookTabChanged>>", self.on_tab_changed)
        self.refresh_all()
        self.every(15000, self.refresh_all)

    def refresh_all(self):
        self.load_tickets()
        self.load_incidents()

    def on_tab_changed(self, _event):
        tab = self.notebook.tab(self.notebook.select(), "text")
        if tab == "Analytics":
            self.refresh_analytics()
        elif tab == "Audit Log":
            self.load_audit()

    # --- queue tab
    def build_queue_tab(self):
        tab = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(tab, text="Ticket Queue")
        self.it_incident_label = ttk.Label(tab, text="", style="Alert.TLabel", wraplength=1000)

        cols = ("ID", "Host", "Error Code", "Priority", "SLA", "Mode", "Tier", "Status", "Incident")
        widths = (80, 120, 100, 100, 110, 150, 150, 120, 70)
        self.tree = ttk.Treeview(tab, columns=cols, show="headings", height=7)
        for col, w in zip(cols, widths):
            self.tree.heading(col, text=col)
            self.tree.column(col, width=w, anchor="center")
        self.tree.tag_configure("breached", foreground=RED)
        self.tree.tag_configure("at_risk", foreground=AMBER)
        self.tree.pack(fill="x", pady=(0, 8))
        self.tree.bind("<<TreeviewSelect>>", self.on_ticket_select)

        ctrl = ttk.Frame(tab)
        ctrl.pack(side="bottom", fill="x", pady=(8, 0))
        ttk.Label(ctrl, text="Tech notes:").pack(side="left", padx=(0, 6))
        self.notes_entry = ttk.Entry(ctrl, width=40)
        self.notes_entry.pack(side="left", padx=4)
        ttk.Button(ctrl, text="Refresh", command=self.refresh_all).pack(side="left", padx=3)
        ttk.Button(ctrl, text="Next Ticket", command=self.pick_next_ticket).pack(side="left", padx=3)
        ttk.Button(ctrl, text="Ask AI (LLM)", command=self.ask_ai).pack(side="left", padx=3)
        ttk.Button(ctrl, text="Mark Resolved", style="Accent.TButton", command=self.handle_resolve).pack(side="right", padx=3)
        ttk.Button(ctrl, text="Escalate to Tier 2", command=self.handle_escalate).pack(side="right", padx=3)

        detail = ttk.Frame(tab)
        detail.pack(fill="both", expand=True)
        self.ai_box = self.make_term(detail, 12)
        self.ai_box.pack(side="left", fill="both", expand=True)
        self.rec_canvas = tk.Canvas(detail, width=380, height=230, bg=TERM, highlightthickness=0)
        self.rec_canvas.pack(side="right", padx=(8, 0), fill="y")
        self.set_text(self.ai_box, "Select a ticket to see the decoded diagnosis, suggested fix, similar past "
                                   "tickets and the flight-recorder history.")
        self.draw_recorder(None)

    def selected_ticket_id(self):
        sel = self.tree.selection()
        return sel[0] if sel else None

    def load_tickets(self):
        def done(res):
            self.tickets_cache = {t["ticket_id"]: t for t in res["tickets"]}
            selected = self.selected_ticket_id()
            for item in self.tree.get_children():
                self.tree.delete(item)
            for t in res["tickets"]:
                tag = t["sla_state"] if t["sla_state"] in ("breached", "at_risk") else ""
                self.tree.insert("", "end", iid=t["ticket_id"], tags=(tag,), values=(
                    t["ticket_id"], t["hostname"], t["error_code"], t["priority"], sla_text(t),
                    t["support_mode"], t["assigned_tier"], t["status"], t["incident_id"] or ""))
            if selected in self.tickets_cache:
                self.tree.selection_set(selected)
        self.run_async(lambda: self.api.get("/api/tickets"), done, self.quiet)

    def on_ticket_select(self, _event):
        tid = self.selected_ticket_id()
        if tid and tid != self.detail_id:
            self.pulse_code_entry.delete(0, tk.END)
            self.show_detail(tid)

    def show_detail(self, tid, force=False):
        self.detail_id = tid
        self.pulse_ticket_lbl.config(text=tid)
        self.run_async(lambda: self.api.get(f"/api/tickets/{tid}"),
                       lambda t: self.render_ticket_detail(t) if t["ticket_id"] == self.detail_id else None,
                       self.quiet)

    def render_ticket_detail(self, t):
        L = [f"TICKET {t['ticket_id']} | {t['client_username']}@{t['hostname']} ({t.get('os_info') or '?'}) | "
             f"opened {to_local(t['created_at'])} | SLA: {sla_text(t)}"]
        if t["remote_enabled"]:
            state = "UNLOCKED" if t["remote_unlocked"] else (
                "code expired" if t["remote_code_expired"] else "locked - get the session code from the client")
            L.append(f"REMOTE ACCESS: authorized by client ({state})")
        elif t["support_mode"] == "Remote Access (Authorized)":
            L.append("REMOTE ACCESS: revoked or ended")
        else:
            L.append("REMOTE ACCESS: not granted (respect client preference)")
        if t.get("incident"):
            L.append(f"INCIDENT #{t['incident']['id']}: {t['incident']['title']}")
        L += [f"RAW DIAGNOSTIC: {t['technical_summary']}", "-" * 78, t["ai_plain_explanation"], ""]
        sug = t.get("suggestion")
        if sug:
            L.append(f"SUGGESTED PLAYBOOK: {sug['playbook']} - {sug['reason']}")
        if t.get("similar"):
            L.append("\nWE'VE SEEN THIS BEFORE:")
            for s in t["similar"]:
                tag = "same machine" if s["same_host"] else "same error"
                note = f" - {s['notes']}" if s["notes"] else ""
                L.append(f"  {s['ticket_id']} [{s['status']}] ({tag}){note}")
        rec = t.get("recorder")
        if rec:
            L.append(f"\nFLIGHT RECORDER ({rec['summary'].get('minutes', 0)} min before the report):")
            L += [f"  * {f}" for f in rec["summary"]["findings"]]
            if rec.get("top_processes"):
                L.append("  Top memory apps: " + ", ".join(f"{p['name']} {p['mem_percent']}%" for p in rec["top_processes"]))
            if rec.get("wifi_signal_percent") is not None:
                L.append(f"  Wi-Fi signal at report time: {rec['wifi_signal_percent']}%")
            for ev in rec.get("event_log_errors") or []:
                L.append(f"  Event log: {ev.get('date', '?')} {ev.get('source', '?')} (ID {ev.get('event_id', '?')})")
        L.append(f"\nTECH NOTES:\n{t['tech_notes'] or 'None'}")
        self.set_text(self.ai_box, "\n".join(L))
        self.draw_recorder(rec["samples"] if rec else None)

    def draw_recorder(self, samples):
        c = self.rec_canvas
        c.delete("all")
        w, h = int(c["width"]), int(c["height"])
        c.create_text(6, 6, anchor="nw", fill=GREY, font=("Segoe UI", 8),
                      text="Flight recorder:  RAM % (blue)   latency ms (green)   red tick = probe failed")
        if not samples:
            c.create_text(w / 2, h / 2, text="No recorder data", fill=GREY)
            return
        pl, pr, pt, pb = 8, 8, 26, 10
        pw, ph, n = w - pl - pr, h - pt - pb, len(samples)
        x = lambda i: pl + pw * i / (n - 1 if n > 1 else 1)
        c.create_rectangle(pl, pt, w - pr, pt + ph, outline="#262f42")

        def line(points, vmax, color):
            pts = []
            for i, v in points:
                pts += [x(i), pt + ph - (min(v, vmax) / vmax) * ph]
            if len(pts) >= 4:
                c.create_line(*pts, fill=color, width=2)
            elif len(pts) == 2:
                c.create_oval(pts[0] - 2, pts[1] - 2, pts[0] + 2, pts[1] + 2, fill=color, outline=color)

        ram = [(i, s["ram"]) for i, s in enumerate(samples) if s.get("ram") is not None]
        lat = [(i, s["latency_ms"]) for i, s in enumerate(samples) if s.get("latency_ms") is not None]
        line(ram, 100, BLUE)
        line(lat, max([v for _, v in lat] + [100]), GREEN)
        for i, s in enumerate(samples):
            if not s.get("net_ok"):
                c.create_line(x(i), pt + ph - 14, x(i), pt + ph, fill=RED, width=2)

    def pick_next_ticket(self):
        cands = [t for t in self.tickets_cache.values() if t["status"] == "Open"]
        if not cands:
            messagebox.showinfo("Queue", "No open tickets - nice work.")
            return
        best = min(cands, key=lambda t: (int(t["priority"][1]),
                                         t["sla_minutes_left"] if t["sla_minutes_left"] is not None else 10 ** 9))
        self.tree.selection_set(best["ticket_id"])
        self.tree.see(best["ticket_id"])

    def ask_ai(self):
        tid = self.selected_ticket_id()
        if not tid:
            messagebox.showwarning("No selection", "Select a ticket first.")
            return

        def done(res):
            text = res["text"] or res["message"]
            self.ai_box.config(state="normal")
            self.ai_box.insert(tk.END, f"\n\nLLM NEXT STEP:\n{text}\n")
            self.ai_box.see(tk.END)
            self.ai_box.config(state="disabled")

        self.run_async(lambda: self.api.post(f"/api/tickets/{tid}/ai", {}, timeout=40), done)

    def handle_escalate(self):
        tid = self.selected_ticket_id()
        if not tid:
            messagebox.showwarning("No selection", "Select a ticket to escalate.")
            return
        notes = self.notes_entry.get()

        def done(_):
            self.notes_entry.delete(0, tk.END)
            self.refresh_all()
            self.show_detail(tid, force=True)
            messagebox.showinfo("Escalated", f"{tid} transferred to Tier 2 Specialist Engineering.")

        self.run_async(lambda: self.api.post(f"/api/tickets/{tid}/escalate", {"notes": notes}), done)

    def handle_resolve(self):
        tid = self.selected_ticket_id()
        if not tid:
            messagebox.showwarning("No selection", "Select a ticket to resolve.")
            return
        notes = self.notes_entry.get()
        cmd_id = self.proof[1] if self.proof and self.proof[0] == tid else None

        def done(_):
            self.notes_entry.delete(0, tk.END)
            if cmd_id:
                self.proof = None
            self.refresh_all()
            self.show_detail(tid, force=True)
            messagebox.showinfo("Resolved", f"{tid} marked as resolved"
                                            + (" with verification proof attached." if cmd_id else "."))

        self.run_async(lambda: self.api.post(f"/api/tickets/{tid}/resolve",
                                             {"notes": notes, "command_id": cmd_id}), done)

    # --- incidents tab
    def build_incident_tab(self):
        tab = ttk.Frame(self.notebook, padding=12)
        self.notebook.add(tab, text="Incidents")
        cols = ("ID", "Error Code", "Title", "Status", "Tickets", "ETA")
        self.inc_tree = ttk.Treeview(tab, columns=cols, show="headings", height=8)
        for col, w in zip(cols, (50, 110, 420, 90, 70, 220)):
            self.inc_tree.heading(col, text=col)
            self.inc_tree.column(col, width=w, anchor="center")
        self.inc_tree.pack(fill="x")
        self.inc_tree.bind("<<TreeviewSelect>>", self.on_incident_select)
        form = ttk.Frame(tab, style="Card.TFrame", padding=12)
        form.pack(fill="x", pady=10)
        ttk.Label(form, text="ETA shown to clients:", style="Card.TLabel").grid(row=0, column=0, sticky="w")
        self.inc_eta = ttk.Entry(form, width=40)
        self.inc_eta.grid(row=0, column=1, padx=8, pady=3)
        ttk.Label(form, text="Message to clients:", style="Card.TLabel").grid(row=1, column=0, sticky="w")
        self.inc_msg = ttk.Entry(form, width=80)
        self.inc_msg.grid(row=1, column=1, padx=8, pady=3, columnspan=2)
        row = ttk.Frame(tab)
        row.pack(fill="x")
        ttk.Button(row, text="Post update to clients", command=self.post_incident_update).pack(side="left")
        ttk.Button(row, text="Resolve incident + all linked tickets", style="Accent.TButton",
                   command=self.resolve_incident).pack(side="right")
        ttk.Label(tab, text="When several machines report the same fault within a short window, DeskBridge opens an "
                            "incident, links the tickets, and shows clients your update so they stop logging duplicates.",
                  style="Sub.TLabel", wraplength=1000).pack(anchor="w", pady=10)
        self.incidents_cache = {}

    def load_incidents(self):
        def done(res):
            self.incidents_cache = {str(i["id"]): i for i in res["incidents"]}
            selected = self.inc_tree.selection()
            for item in self.inc_tree.get_children():
                self.inc_tree.delete(item)
            for i in res["incidents"]:
                self.inc_tree.insert("", "end", iid=str(i["id"]), values=(
                    i["id"], i["error_code"], i["title"], i["status"], i["ticket_count"], i["eta_text"] or "-"))
            if selected and selected[0] in self.incidents_cache:
                self.inc_tree.selection_set(selected[0])
            open_inc = [i for i in res["incidents"] if i["status"] == "Open"]
            if open_inc:
                self.it_incident_label.config(
                    text=f"ACTIVE INCIDENTS ({len(open_inc)}): " + " | ".join(i["title"] for i in open_inc[:2]))
                self.it_incident_label.pack(fill="x", pady=(0, 6), before=self.tree)
            else:
                self.it_incident_label.pack_forget()
        self.run_async(lambda: self.api.get("/api/incidents"), done, self.quiet)

    def on_incident_select(self, _e):
        sel = self.inc_tree.selection()
        inc = self.incidents_cache.get(sel[0]) if sel else None
        if inc:
            self.inc_eta.delete(0, tk.END)
            self.inc_eta.insert(0, inc["eta_text"] or "")
            self.inc_msg.delete(0, tk.END)
            self.inc_msg.insert(0, inc["client_message"] or "")

    def post_incident_update(self):
        sel = self.inc_tree.selection()
        if not sel:
            messagebox.showwarning("No selection", "Select an incident.")
            return
        body = {"eta_text": self.inc_eta.get(), "client_message": self.inc_msg.get()}
        self.run_async(lambda: self.api.post(f"/api/incidents/{sel[0]}/update", body),
                       lambda r: (self.load_incidents(), messagebox.showinfo("Posted", "Clients will see this update.")))

    def resolve_incident(self):
        sel = self.inc_tree.selection()
        if not sel:
            messagebox.showwarning("No selection", "Select an incident.")
            return
        if not messagebox.askyesno("Resolve incident", "Resolve this incident and close all linked open tickets?"):
            return
        body = {"resolve_linked": True, "note": self.notes_entry.get()}

        def done(res):
            self.refresh_all()
            messagebox.showinfo("Resolved", f"Incident closed. {res['tickets_resolved']} ticket(s) resolved.")

        self.run_async(lambda: self.api.post(f"/api/incidents/{sel[0]}/resolve", body), done)

    # --- Pulse tab
    def build_pulse_tab(self):
        from playbooks import PLAYBOOKS
        tab = ttk.Frame(self.notebook, padding=12)
        self.notebook.add(tab, text="Pulse Remote Remediation")
        card = ttk.Frame(tab, style="Card.TFrame", padding=10)
        card.pack(fill="x", pady=(0, 8))
        ttk.Label(card, text="Selected ticket:", style="Card.TLabel").grid(row=0, column=0, padx=4)
        self.pulse_ticket_lbl = ttk.Label(card, text="None", style="Pin.TLabel")
        self.pulse_ticket_lbl.grid(row=0, column=1, padx=6)
        ttk.Label(card, text="Client's session code:", style="Card.TLabel").grid(row=0, column=2, padx=4)
        self.pulse_code_entry = ttk.Entry(card, width=10)
        self.pulse_code_entry.grid(row=0, column=3, padx=4)
        ttk.Button(card, text="Unlock session", command=self.unlock_session).grid(row=0, column=4, padx=6)
        ttk.Button(card, text="Test handshake", command=lambda: self.push_pulse_action("PING")).grid(row=0, column=5, padx=6)

        grid = ttk.Frame(tab)
        grid.pack(fill="x", pady=4)
        for idx, (key, info) in enumerate(PLAYBOOKS.items()):
            ttk.Button(grid, text=f"Run: {info['name']}", command=lambda k=key: self.push_pulse_action(k)
                       ).grid(row=idx // 2, column=idx % 2, sticky="ew", padx=4, pady=3)
        grid.columnconfigure(0, weight=1)
        grid.columnconfigure(1, weight=1)
        self.pulse_terminal = self.make_term(tab, 14)
        self.pulse_terminal.pack(fill="both", expand=True, pady=(6, 0))
        self.term_write("1) Select a ticket where the client authorized remote access.\n"
                        "2) Ask the client for their session code and unlock.\n"
                        "3) Push a playbook - the client approves it, and DeskBridge re-checks the machine to "
                        "prove whether it worked.\n")

    def term_write(self, text):
        self.pulse_terminal.insert(tk.END, text)
        self.pulse_terminal.see(tk.END)

    def unlock_session(self):
        tid = self.selected_ticket_id()
        pin = self.pulse_code_entry.get().strip()
        if not tid or not pin:
            messagebox.showwarning("Unlock", "Select a ticket and enter the client's session code.")
            return

        def done(res):
            self.term_write(f"\n[UNLOCKED] {tid} until {to_local(res['unlocked_until'])} (local time)\n")
            self.pulse_code_entry.delete(0, tk.END)
            self.show_detail(tid, force=True)

        self.run_async(lambda: self.api.post(f"/api/tickets/{tid}/remote/unlock", {"pin": pin}), done)

    def push_pulse_action(self, action):
        tid = self.selected_ticket_id()
        if not tid:
            messagebox.showwarning("No selection", "Select a ticket first.")
            return
        self.term_write(f"\n>>> Queuing '{action}' on {tid} - waiting for the client to approve...\n")

        def work():
            cid = self.api.post("/api/commands", {"ticket_id": tid, "action": action})["command_id"]
            cmd = {"id": cid, "status": "expired", "output": "No response from the client.", "verification": None}
            deadline = time.time() + config.COMMAND_EXPIRY_SECONDS + 10
            while time.time() < deadline:
                cmd = self.api.get(f"/api/commands/{cid}")
                if cmd["status"] not in ("queued", "delivered"):
                    break
                time.sleep(1.5)
            return cmd

        def done(cmd):
            self.term_write(f"[STATUS: {cmd['status']}]\n{cmd['output']}\n")
            vt = verification_text(cmd.get("verification"))
            if vt:
                self.term_write(vt + "\n")
            v = cmd.get("verification")
            if cmd["status"] == "success" and v and v.get("improved") and action != "PING":
                self.proof = (tid, cmd["id"])
                self.notes_entry.delete(0, tk.END)
                self.notes_entry.insert(0, f"Pulse [{action}] fixed: {v['before_code']} -> {v['after_code']}")
                self.term_write("Fix verified. Go to Ticket Queue and click 'Mark Resolved' to attach the proof.\n")
            self.show_detail(tid, force=True)

        self.run_async(work, done)

    # --- analytics tab
    def build_analytics_tab(self):
        tab = ttk.Frame(self.notebook, padding=16)
        self.notebook.add(tab, text="Analytics")
        self.analytics_text = self.make_term(tab, 15, fg=FG, font_size=10)
        self.analytics_text.pack(fill="both", expand=True, pady=(0, 10))
        row = ttk.Frame(tab)
        row.pack(fill="x")
        ttk.Button(row, text="Refresh Metrics", command=self.refresh_analytics).pack(side="left")
        ttk.Button(row, text="Export Tickets to CSV", style="Accent.TButton", command=self.export_csv).pack(side="right")

    def refresh_analytics(self):
        def done(a):
            L = ["DESKBRIDGE OPERATIONAL ANALYTICS", "=" * 62,
                 f"Total tickets                : {a['total']}",
                 f"Reached IT                   : {a['reached_it']}   (open {a['open']}, escalated {a['escalated']})",
                 f"Resolved by IT               : {a['resolved_by_it']}"
                 + (f"   mean time to resolve {a['mttr_minutes']} min" if a['mttr_minutes'] is not None else ""),
                 f"Self-service deflection      : {a['self_service_resolved']} ({a['deflection_rate']}% confirmed fixed by the user)",
                 f"Awaiting user confirmation   : {a['awaiting_confirmation']}",
                 f"Open incidents               : {a['open_incidents']}",
                 f"SLA                          : met {a['sla']['met']} | on track {a['sla']['ok']} | "
                 f"at risk {a['sla']['at_risk']} | breached {a['sla']['breached']}",
                 "", "TOP ITIL CATEGORIES:"]
            L += [f"  - {k:<30}: {v}" for k, v in a["by_category"]] or ["  (none)"]
            L += ["", "TOP ERROR CODES:"] + ([f"  - {k:<30}: {v}" for k, v in a["by_error_code"]] or ["  (none)"])
            L += ["", "PLAYBOOK EFFECTIVENESS (verified by before/after scan):"]
            L += [f"  - {k:<20}: fixed {v['fixed']}/{v['runs']}" for k, v in a["playbooks"].items()] or ["  (no remote fixes yet)"]
            self.set_text(self.analytics_text, "\n".join(L))
        self.run_async(lambda: self.api.get("/api/analytics"), done, self.quiet)

    def export_csv(self):
        def done(res):
            tickets = res["tickets"]
            if not tickets:
                messagebox.showwarning("No data", "No tickets to export.")
                return
            fields = [k for k, v in tickets[0].items() if not isinstance(v, (dict, list))]
            name = f"deskbridge_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
            with open(name, "w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
                w.writeheader()
                w.writerows(tickets)
            messagebox.showinfo("Export complete", f"Saved to:\n{name}")
        self.run_async(lambda: self.api.get("/api/tickets"), done)

    # --- audit tab
    def build_audit_tab(self):
        tab = ttk.Frame(self.notebook, padding=12)
        self.notebook.add(tab, text="Audit Log")
        cols = ("Time", "Actor", "Role", "Event", "Ticket", "Detail")
        self.audit_tree = ttk.Treeview(tab, columns=cols, show="headings")
        for col, w in zip(cols, (140, 110, 80, 150, 80, 440)):
            self.audit_tree.heading(col, text=col)
            self.audit_tree.column(col, width=w, anchor="w")
        self.audit_tree.pack(fill="both", expand=True)
        ttk.Button(tab, text="Refresh", command=self.load_audit).pack(anchor="e", pady=(8, 0))

    def load_audit(self):
        def done(res):
            for item in self.audit_tree.get_children():
                self.audit_tree.delete(item)
            for e in res["events"]:
                self.audit_tree.insert("", "end", values=(
                    to_local(e["ts"]), e["actor"], e["role"], e["event"], e["ticket_id"], e["detail"]))
        self.run_async(lambda: self.api.get("/api/audit"), done, self.quiet)


if __name__ == "__main__":
    root = tk.Tk()
    DeskBridgeApp(root)
    root.mainloop()
