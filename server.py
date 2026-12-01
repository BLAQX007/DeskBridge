"""DeskBridge broker server (standard library only).

    python server.py seed-demo                 # create DEMO accounts (never on a real deployment)
    python server.py add-user alice --role it_team --name "Alice A" --org "IT" --tenant acme
    python server.py serve --host 0.0.0.0 --port 8765 [--cert cert.pem --key key.pem]

Clients and technicians only make OUTBOUND HTTPS calls to this server; nothing listens on a
client machine. Run it behind TLS (built-in --cert/--key, or a reverse proxy such as Caddy/nginx).
"""
import argparse
import getpass
import json
import re
import ssl
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import config
import database
import service
from service import ApiError

ROUTES = []


def route(method, pattern, auth=True):
    regex = re.compile("^" + pattern + "$")

    def deco(fn):
        ROUTES.append((method, regex, fn, auth))
        return fn
    return deco


# ------------------------------------------------------------------------------ routes
@route("GET", r"/api/health", auth=False)
def health(user, m, q, body):
    return {"status": "ok"}


@route("POST", r"/api/login", auth=False)
def login(user, m, q, body):
    return service.login(body.get("username"), body.get("password"))


@route("POST", r"/api/logout")
def logout(user, m, q, body):
    database.delete_session(user["_token"])
    return {"ok": True}


@route("GET", r"/api/me")
def me(user, m, q, body):
    return {k: v for k, v in user.items() if k != "_token"}


@route("POST", r"/api/tickets")
def create_ticket(user, m, q, body):
    return service.create_ticket(user, body)


@route("GET", r"/api/tickets")
def list_tickets(user, m, q, body):
    return service.list_tickets(user)


@route("GET", r"/api/tickets/([\w-]+)")
def get_ticket(user, m, q, body):
    return service.get_ticket(user, m.group(1))


@route("POST", r"/api/tickets/([\w-]+)/escalate")
def escalate(user, m, q, body):
    return service.escalate_ticket(user, m.group(1), body.get("notes", ""))


@route("POST", r"/api/tickets/([\w-]+)/resolve")
def resolve(user, m, q, body):
    return service.resolve_ticket(user, m.group(1), body.get("notes", ""), body.get("command_id"))


@route("POST", r"/api/tickets/([\w-]+)/confirm")
def confirm(user, m, q, body):
    return service.confirm_self_service(user, m.group(1), body)


@route("POST", r"/api/tickets/([\w-]+)/ai")
def ai(user, m, q, body):
    return service.ai_next_step(user, m.group(1))


@route("POST", r"/api/tickets/([\w-]+)/remote/unlock")
def unlock(user, m, q, body):
    return service.unlock_remote(user, m.group(1), body.get("pin"))


@route("POST", r"/api/tickets/([\w-]+)/remote/revoke")
def revoke(user, m, q, body):
    return service.revoke_remote(user, m.group(1))


@route("POST", r"/api/tickets/([\w-]+)/remote/request")
def request_remote(user, m, q, body):
    return service.request_remote(user, m.group(1))


@route("GET", r"/api/incidents")
def incidents(user, m, q, body):
    return service.list_incidents(user)


@route("GET", r"/api/incidents/active")
def incidents_active(user, m, q, body):
    return service.active_incidents(user)


@route("POST", r"/api/incidents/(\d+)/update")
def incident_update(user, m, q, body):
    return service.update_incident(user, int(m.group(1)), body)


@route("POST", r"/api/incidents/(\d+)/resolve")
def incident_resolve(user, m, q, body):
    return service.resolve_incident(user, int(m.group(1)), body)


@route("POST", r"/api/commands")
def commands(user, m, q, body):
    return service.queue_command(user, body)


@route("GET", r"/api/commands/(\d+)")
def command_get(user, m, q, body):
    return service.get_command(user, int(m.group(1)))


@route("GET", r"/api/agent/poll")
def agent_poll(user, m, q, body):
    return service.agent_poll(user, (q.get("hostname") or [""])[0])


@route("POST", r"/api/agent/result/(\d+)")
def agent_result(user, m, q, body):
    return service.post_result(user, int(m.group(1)), body)


@route("GET", r"/api/analytics")
def analytics(user, m, q, body):
    return service.analytics(user)


@route("GET", r"/api/audit")
def audit(user, m, q, body):
    return service.audit_list(user)


# ------------------------------------------------------------------------------ HTTP
class Handler(BaseHTTPRequestHandler):
    server_version = "DeskBridge/2.0"

    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def _send(self, status, obj):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > 1_000_000:
            raise ApiError(413, "Request body too large.")
        raw = self.rfile.read(length) if length else b""
        body = json.loads(raw) if raw else {}
        if not isinstance(body, dict):
            raise ApiError(400, "JSON object expected.")
        return body

    def _user(self):
        auth = self.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else None
        user = database.user_from_token(token)
        if not user:
            raise ApiError(401, "Not authenticated. Please sign in again.")
        user["_token"] = token
        return user

    def _dispatch(self, method):
        parsed = urlparse(self.path)
        try:
            for m, regex, fn, auth in ROUTES:
                if m != method:
                    continue
                match = regex.match(parsed.path)
                if not match:
                    continue
                user = self._user() if auth else None
                body = self._body() if method == "POST" else {}
                return self._send(200, fn(user, match, parse_qs(parsed.query), body))
            raise ApiError(404, "Not found.")
        except ApiError as e:
            self._send(e.status, {"error": e.message})
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
            self._send(400, {"error": "Invalid request."})
        except Exception:
            traceback.print_exc()
            self._send(500, {"error": "Internal server error."})

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")


def make_server(host, port, certfile=None, keyfile=None):
    srv = ThreadingHTTPServer((host, port), Handler)
    srv.daemon_threads = True
    if certfile:
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.load_cert_chain(certfile, keyfile)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    return srv


# -------------------------------------------------------------------------------- CLI
def main():
    p = argparse.ArgumentParser(description="DeskBridge broker server")
    sub = p.add_subparsers(dest="cmd")
    s = sub.add_parser("serve", help="run the server (default)")
    s.add_argument("--host", default=config.BIND_HOST)
    s.add_argument("--port", type=int, default=config.BIND_PORT)
    s.add_argument("--cert")
    s.add_argument("--key")
    sub.add_parser("seed-demo", help="create demo accounts (DEMO ONLY)")
    a = sub.add_parser("add-user", help="create or update a user")
    a.add_argument("username")
    a.add_argument("--role", choices=["client", "it_team"], required=True)
    a.add_argument("--name", required=True)
    a.add_argument("--org", required=True)
    a.add_argument("--tenant", required=True)
    a.add_argument("--access", help="it_team only: comma-separated tenants this technician may serve")
    args = p.parse_args()

    database.init_db()

    if args.cmd == "seed-demo":
        for username, password, role in database.seed_demo():
            print(f"  {role:8} {username:10} password: {password}")
        print("Demo accounts created. These passwords are public - do not use them in production.")
        return
    if args.cmd == "add-user":
        pw = getpass.getpass("Password (min 8 chars): ")
        if pw != getpass.getpass("Repeat password: "):
            sys.exit("Passwords do not match.")
        access = [t.strip() for t in args.access.split(",")] if args.access else None
        database.create_user(args.username, pw, args.role, args.name, args.org, args.tenant, access)
        print(f"User '{args.username}' saved.")
        return

    host = getattr(args, "host", config.BIND_HOST)
    port = getattr(args, "port", config.BIND_PORT)
    cert, key = getattr(args, "cert", None), getattr(args, "key", None)
    if host not in ("127.0.0.1", "localhost") and not cert:
        print("WARNING: listening on a network interface without TLS. Use --cert/--key or a TLS reverse proxy.")
    srv = make_server(host, port, cert, key)
    print(f"DeskBridge server on {'https' if cert else 'http'}://{host}:{port}  (db: {config.DB_PATH})")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")


if __name__ == "__main__":
    main()
