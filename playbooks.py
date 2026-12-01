"""Allow-listed remediation playbooks.

The broker only ever sends a playbook KEY. The client agent looks the key up in its own local
PLAYBOOKS table, so a compromised server or technician account can never make a client run an
arbitrary command. No playbook uses a shell.
"""
import os
import platform
import shutil
import subprocess
import tempfile
import time

try:
    import psutil
except ImportError:  # optional
    psutil = None


def _run(cmd, timeout=30):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    out = r.stdout.strip() or r.stderr.strip() or "(no output)"
    return r.returncode == 0, f"$ {' '.join(cmd)}\n{out}"


def _clear_temp(max_age_hours=24):
    root = tempfile.gettempdir()
    cutoff = time.time() - max_age_hours * 3600
    freed = removed = 0
    for dirpath, _dirs, files in os.walk(root, topdown=False):
        for name in files:
            path = os.path.join(dirpath, name)
            try:
                if os.path.islink(path):
                    continue
                st = os.stat(path)
                if st.st_mtime < cutoff:
                    os.remove(path)
                    freed += st.st_size
                    removed += 1
            except OSError:
                continue  # in use / not ours - skip
    return True, f"Removed {removed} temp file(s) older than {max_age_hours}h from {root}; freed {freed / 1024**2:.1f} MB."


def _net_info():
    lines = []
    if psutil:
        up_h = (time.time() - psutil.boot_time()) / 3600
        lines.append(f"System uptime: {up_h:.1f} h")
    if platform.system().lower() == "windows":
        ok, out = _run(["ipconfig"])
    elif shutil.which("ip"):
        ok, out = _run(["ip", "addr"])
    elif shutil.which("ifconfig"):
        ok, out = _run(["ifconfig"])
    else:
        ok, out = False, "No network inspection tool found."
    lines.append(out)
    return ok, "\n".join(lines)


def _steps(win_steps, unix_steps):
    def runner():
        steps = win_steps if platform.system().lower() == "windows" else unix_steps
        outputs = []
        for step in steps:
            try:
                ok, out = _run(step)
            except FileNotFoundError:
                return False, f"Command not found: {step[0]}"
            except subprocess.TimeoutExpired:
                return False, f"Timed out: {' '.join(step)}"
            outputs.append(out)
            if not ok:
                return False, "\n".join(outputs)
        return True, "\n".join(outputs)
    return runner


PLAYBOOKS = {
    "FLUSH_DNS": {
        "name": "Flush DNS Resolver Cache",
        "risk": "Low",
        "description": "Clears stale DNS records to fix website loading or name resolution errors.",
        "run": _steps([["ipconfig", "/flushdns"]], [["echo", "Simulated DNS flush (non-Windows)"]]),
    },
    "RENEW_IP": {
        "name": "Renew DHCP IP Lease",
        "risk": "Medium (brief network blip)",
        "description": "Renews your local IP address to resolve IP conflicts or gateway drops.",
        "run": _steps([["ipconfig", "/renew"]], [["echo", "Simulated IP renew (non-Windows)"]]),
    },
    "RESTART_SPOOLER": {
        "name": "Restart Print Spooler Service",
        "risk": "Low (needs administrator rights)",
        "description": "Clears stuck print jobs by restarting the Windows Print Spooler service.",
        "run": _steps([["net", "stop", "spooler"], ["net", "start", "spooler"]],
                      [["echo", "Simulated spooler restart (non-Windows)"]]),
    },
    "CLEAR_TEMP": {
        "name": "Clear Old Temporary Files",
        "risk": "Low (deletes temp files older than 24h)",
        "description": "Frees disk space by deleting temporary files older than 24 hours. Your documents are not touched.",
        "run": _clear_temp,
    },
    "SYS_UPTIME": {
        "name": "Check Uptime & Network Config",
        "risk": "Read-Only",
        "description": "Reads uptime and IP configuration without changing anything.",
        "run": _net_info,
    },
}


def playbook_catalogue():
    """Safe-to-share description of the playbooks (no callables)."""
    return {k: {f: v[f] for f in ("name", "risk", "description")} for k, v in PLAYBOOKS.items()}


def execute_playbook(key):
    pb = PLAYBOOKS.get(key)
    if not pb:
        return False, "Error: unknown or unauthorized playbook."
    try:
        return pb["run"]()
    except Exception as e:
        return False, f"Execution failed: {e}"
