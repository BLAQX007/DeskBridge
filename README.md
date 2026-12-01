# DeskBridge
<img width="981" height="707" alt="LOGIN PAGE" src="https://github.com/user-attachments/assets/8235d446-3b30-4ad6-9be4-f68a8d98b4b7" />
<img width="985" height="704" alt="permission to run fixing" src="https://github.com/user-attachments/assets/69beb1a0-d6fd-45dd-92e2-db515323691c" />

Automated IT triage, an ITIL-style help desk and consent-gated remote remediation, built with the Python standard library (plus optional `psutil`).

The ticket arrives **already diagnosed**, with **history**, and can be **fixed with proof**.
<img width="975" height="697" alt="ticket 2" src="https://github.com/user-attachments/assets/87307a92-7b00-4b96-a2dc-a0d8aad8a978" />


## What makes it different

| Feature | What it does |
|---|---|
| **Flight recorder** | Keeps a rolling 10-minute history (RAM, CPU, latency, drops, top processes, Wi-Fi, Windows event log). Press `Ctrl + .` and it is attached to the ticket, so "it was slow earlier" becomes evidence. |
| **Closed-loop verification** | After a playbook runs, the client re-scans itself. The tech sees `NET-DNS-204 -> SYS-OK-000 [IMPROVED]` and that proof is attached when the ticket is resolved. |
| **Incident detection** | 3+ machines with the same error within 20 min open an incident, link the tickets, and show clients a "known issue + ETA" banner so they stop logging duplicates. |
| **"Seen this before"** | Similar past tickets (same error or same machine) with the notes that fixed them, plus a playbook suggestion based on **verified** past fixes. |
| **Consent-gated remote fixes** | Outbound-only agent (works through NAT/firewalls). One-time session code (15 min, 5 attempts), client approves every action, allow-listed playbooks only, instant revoke. |
| **Audit log** | Who ran what, on which machine, and whether the client approved. |
| **SLA timers** | Deadlines by priority, colour-coded queue, "Next Ticket" picks by priority then SLA. |
| **Multi-tenant** | Technicians only see tenants they are granted (e.g. an MSP serving several clients). |
| **Optional LLM** | "Ask AI" button for a next-step suggestion when `DESKBRIDGE_LLM_API_KEY` is set. |

## Architecture

```
 Client PC (main.py)                 Broker (server.py)                 Tech PC (main.py)
 diagnostics + recorder  --HTTPS-->  SQLite, auth, tenants,  <--HTTPS--  queue, incidents,
 agent long-polls (outbound)         incidents, audit, SLA               pulse, analytics
```

Nothing listens on a client machine. The server only ever sends a playbook **key**; the client runs its own local allow-list, so a compromised server or tech account cannot run arbitrary commands.

## Quick start (demo)

```bash
pip install -r requirements.txt        # optional (psutil)
python server.py seed-demo             # DEMO accounts only
python server.py serve                 # terminal 1
python main.py                         # terminal 2 (run several windows)
```

| Role | Username | Password |
|---|---|---|
| Client (tenant acme) | `client1` | `pass1234` |
| Client (tenant globex) | `client2` | `pass1234` |
| Internal IT (acme) | `tech1` | `admin1234` |
| MSP tech (acme + globex) | `msp_tech` | `msp12345` |

<img width="985" height="704" alt="permission to run fixing" src="https://github.com/user-attachments/assets/28383302-cca1-4ba9-9ffa-d8eaab480bdf" />


**Demo script (about 2 minutes)**
1. `python simulate_incident.py` creates 4 tickets from "different PCs" and an incident opens.
2. Log in as `tech1`: see the incident, SLA timers, the suggested playbook and similar tickets.
3. Log in as `client1` in another window: scan with `Ctrl + .`, choose *Remote Access*, note the session code.
4. As `tech1`: select that ticket, enter the code, **Unlock session**, run a playbook. Approve on the client, then watch the before/after verification and click **Mark Resolved**.

## Tests

```bash
python -m unittest -v test_backend     # 19 tests: auth, tenants, incidents, remote flow, SLA, HTTP
```

## Deploying for real

1. **Never run `seed-demo`.** Create users: `python server.py add-user alice --role it_team --name "Alice A" --org "IT" --tenant acme`
2. **Use TLS.** Either `python server.py serve --host 0.0.0.0 --cert cert.pem --key key.pem`, or (better) keep the server on `127.0.0.1` behind Caddy/nginx. The desktop app warns when the server URL is plain HTTP.
3. Point clients at it: `DESKBRIDGE_SERVER=https://support.example.com python main.py`
4. Set `DESKBRIDGE_DB` to a persistent path and back it up. Optionally set `DESKBRIDGE_LLM_API_KEY`.
5. Known limits: SQLite suits a small team (swap `database.py` for Postgres to scale); the login throttle is in-memory (single process); the technician UI is Tk, so a web UI would be the next step.

## Security notes

- Passwords hashed with PBKDF2-SHA256 (600k iterations); session tokens stored only as hashes.
- Session codes are hashed, expire, are attempt-limited, and are revoked on resolve/logout.
- Every query is tenant-scoped; clients can only see their own tickets.
- `.gitignore` excludes databases and keys. Do not commit real credentials.

## Files

`server.py` HTTP broker/CLI · `service.py` business rules · `database.py` schema/auth · `insights.py` decoder, SLA, history, LLM hook · `security.py` hashing · `config.py` settings · `main.py` Tk app · `agent.py` remote agent · `diagnostics.py` triage · `recorder.py` flight recorder · `playbooks.py` allow-listed fixes · `simulate_incident.py` demo · `test_backend.py` tests
