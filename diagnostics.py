"""Cross-platform diagnostics and triage.

Uses psutil when installed (recommended) and falls back to the standard library otherwise.
"""
import ctypes
import os
import platform
import shutil
import socket
import threading
import time
from datetime import datetime

try:
    import psutil
except ImportError:  # optional
    psutil = None

PROBES = [("1.1.1.1", 443), ("8.8.8.8", 53)]


def tcp_latency_ms(host, port, timeout=2.0):
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
        return round((time.perf_counter() - start) * 1000, 1)
    except OSError:
        return None


def check_internet(timeout=2.0):
    """TCP probes instead of ICMP ping: works on every OS and through firewalls that drop ping."""
    for host, port in PROBES:
        latency = tcp_latency_ms(host, port, timeout)
        if latency is not None:
            return True, latency
    return False, None


def _with_timeout(fn, timeout):
    # socket.gethostbyname has no timeout of its own, so run it in a thread.
    result = {}

    def target():
        try:
            result["v"] = fn()
        except Exception:
            result["v"] = None

    t = threading.Thread(target=target, daemon=True)
    t.start()
    t.join(timeout)
    return result.get("v")


def check_dns(domains=("google.com", "cloudflare.com"), timeout=3.0):
    return any(_with_timeout(lambda d=d: socket.gethostbyname(d), timeout) for d in domains)


def _system_root():
    if platform.system() == "Windows":
        return os.environ.get("SystemDrive", "C:") + "\\"
    return "/"


def check_disk_space(path=None):
    total, _used, free = shutil.disk_usage(path or _system_root())
    return round(free / total * 100, 1), round(free / 1024 ** 3, 1)


def _windows_ram():
    class MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [
            ("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
            ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
            ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
            ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
            ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
        ]

    stat = MEMORYSTATUSEX()
    stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat))
    return float(stat.dwMemoryLoad)


def _linux_ram():
    info = {}
    with open("/proc/meminfo") as f:
        for line in f:
            key, value = line.split(":", 1)
            info[key] = int(value.strip().split()[0])
    return round(100.0 * (1 - info["MemAvailable"] / info["MemTotal"]), 1)


def check_ram_usage():
    """Returns RAM usage percent, or None if it can't be determined on this platform."""
    try:
        if psutil:
            return float(psutil.virtual_memory().percent)
        system = platform.system()
        if system == "Windows":
            return _windows_ram()
        if system == "Linux":
            return _linux_ram()
    except Exception:
        pass
    return None


def check_cpu_usage():
    return float(psutil.cpu_percent(interval=None)) if psutil else None


def priority_rank(priority):
    """'P1 - Critical' -> 1 (lower = more severe)."""
    try:
        return int(priority[1])
    except (IndexError, ValueError):
        return 9


def run_system_diagnostics():
    """Runs a full triage and returns a structured ITIL report."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    hostname = socket.gethostname()
    os_info = f"{platform.system()} {platform.release()}"

    internet_ok, latency = check_internet()
    dns_ok = check_dns() if internet_ok else False
    free_disk_pct, free_disk_gb = check_disk_space()
    ram_pct = check_ram_usage()
    cpu_pct = check_cpu_usage()

    if not internet_ok:
        diagnosis = {
            "error_code": "NET-CONN-101",
            "itil_category": "Network & Connectivity",
            "priority": "P1 - Critical",
            "summary": "No outbound internet connection detected (TCP probes to 1.1.1.1:443 and 8.8.8.8:53 failed).",
            "can_self_fix": True,
            "self_fix_steps": [
                "1. Check if Wi-Fi is turned on or if your Ethernet cable is plugged in securely.",
                "2. Turn Airplane Mode ON for 10 seconds, then turn it OFF.",
                "3. Restart your Wi-Fi router or mobile hotspot.",
                "4. If the issue persists after 2 minutes, submit this ticket to IT Support.",
            ],
        }
    elif not dns_ok:
        diagnosis = {
            "error_code": "NET-DNS-204",
            "itil_category": "Network & Connectivity",
            "priority": "P2 - High",
            "summary": "Internet is reachable, but DNS name resolution failed.",
            "can_self_fix": True,
            "self_fix_steps": [
                "1. Open Command Prompt and type: ipconfig /flushdns",
                "2. Disconnect and reconnect to your Wi-Fi network.",
                "3. Close and reopen your web browser.",
                "4. If websites still fail to load, escalate to IT Support.",
            ],
        }
    elif free_disk_pct < 10.0:
        diagnosis = {
            "error_code": "HW-DISK-305",
            "itil_category": "Hardware & Storage",
            "priority": "P2 - High",
            "summary": f"Critically low disk space ({free_disk_pct}% / {free_disk_gb} GB remaining).",
            "can_self_fix": False,
            "self_fix_steps": [
                "Storage is critically full. IT Support can safely clean system files or expand storage.",
            ],
        }
    elif ram_pct is not None and ram_pct > 90.0:
        diagnosis = {
            "error_code": "PERF-RAM-402",
            "itil_category": "System Performance",
            "priority": "P3 - Medium",
            "summary": f"High memory utilization detected ({ram_pct}% RAM in use).",
            "can_self_fix": True,
            "self_fix_steps": [
                "1. Close unused browser tabs and background applications.",
                "2. Press Ctrl + Shift + Esc to open Task Manager and check the top memory apps.",
                "3. Save your work and restart your computer if performance remains slow.",
            ],
        }
    else:
        diagnosis = {
            "error_code": "SYS-OK-000",
            "itil_category": "General Inquiry / Software",
            "priority": "P4 - Low",
            "summary": "Core network, DNS, disk and memory checks passed. The issue may be application-specific.",
            "can_self_fix": False,
            "self_fix_steps": [
                "Automated checks look healthy. Please pick your preferred IT support option below.",
            ],
        }

    return {
        "timestamp": timestamp,
        "hostname": hostname,
        "os_info": os_info,
        "telemetry": {
            "internet_connected": internet_ok,
            "dns_working": dns_ok,
            "latency_ms": latency,
            "disk_free_percent": free_disk_pct,
            "disk_free_gb": free_disk_gb,
            "ram_usage_percent": ram_pct,
            "cpu_percent": cpu_pct,
        },
        "diagnosis": diagnosis,
    }


def compare_reports(before, after):
    """Closed-loop verification: did the fix actually improve things?"""
    b, a = before["diagnosis"], after["diagnosis"]
    improved = a["error_code"] != b["error_code"] and priority_rank(a["priority"]) > priority_rank(b["priority"])
    return {
        "before_code": b["error_code"], "after_code": a["error_code"],
        "before_priority": b["priority"], "after_priority": a["priority"],
        "improved": improved,
        "before": before["telemetry"], "after": after["telemetry"],
    }


if __name__ == "__main__":
    report = run_system_diagnostics()
    print(f"Machine: {report['hostname']} ({report['os_info']})")
    print(f"Telemetry: {report['telemetry']}")
    d = report["diagnosis"]
    print(f"{d['error_code']} | {d['itil_category']} | {d['priority']}\n{d['summary']}")
