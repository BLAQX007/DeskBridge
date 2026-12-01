"""Central configuration. Everything can be overridden with environment variables."""
import os

# --- Networking -------------------------------------------------------------
SERVER_URL = os.environ.get("DESKBRIDGE_SERVER", "http://127.0.0.1:8765")  # used by clients
BIND_HOST = os.environ.get("DESKBRIDGE_BIND", "127.0.0.1")                 # used by the server
BIND_PORT = int(os.environ.get("DESKBRIDGE_PORT", "8765"))
# NOTE: new default name so an old DeskBridge v1 database is never opened by mistake.
DB_PATH = os.environ.get("DESKBRIDGE_DB", "deskbridge_server.db")

# --- Auth -------------------------------------------------------------------
SESSION_HOURS = 8
LOGIN_MAX_FAILURES = 5
LOGIN_LOCK_SECONDS = 300

# --- Remote support (Pulse) -------------------------------------------------
PIN_TTL_MINUTES = 15          # how long the client's session code can be used to unlock
PIN_MAX_ATTEMPTS = 5          # wrong codes before the ticket's code is locked
REMOTE_SESSION_MINUTES = 30   # how long a tech stays unlocked after entering the code
COMMAND_EXPIRY_SECONDS = 120  # a queued playbook expires if the client doesn't answer
POLL_WAIT_SECONDS = 20        # agent long-poll length

# --- Incident detection -----------------------------------------------------
INCIDENT_THRESHOLD = 3        # distinct machines with the same error code...
INCIDENT_WINDOW_MINUTES = 20  # ...within this window opens an incident

# --- SLA targets (hours to resolve, by priority) ------------------------------
SLA_HOURS = {"P1": 1, "P2": 4, "P3": 8, "P4": 24}

# --- Support options ----------------------------------------------------------
SUPPORT_MODES = [
    "Self-Troubleshoot",
    "Remote Access (Authorized)",
    "Voice / Video Walkthrough",
    "Walk-In IT Support",
]
IT_MODES = SUPPORT_MODES[1:]
STATUS_PENDING_SELF = "Self-Service (Awaiting Confirmation)"
