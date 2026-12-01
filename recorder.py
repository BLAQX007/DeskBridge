"""Flight recorder: a rolling 10-minute history of machine health.

When the user reports a problem the history is attached to the ticket, so technicians can see what
happened BEFORE the report - including intermittent faults that are gone by the time anyone looks.
"""
import platform
import re
import statistics
import subprocess
import threading
import time
from collections import deque

import diagnostics

try:
    import psutil
except ImportError:  # optional
    psutil = None


def top_processes(n=5):
    """Top memory consumers, grouped by process name (so 40 'chrome.exe' count as one)."""
    if not psutil:
        return []
    totals = {}
    for p in psutil.process_iter(["name", "memory_percent"]):
        try:
            name = p.info["name"] or "?"
            totals[name] = totals.get(name, 0.0) + (p.info["memory_percent"] or 0.0)
        except Exception:
            continue
    ranked = sorted(totals.items(), key=lambda kv: kv[1], reverse=True)[:n]
    return [{"name": k, "mem_percent": round(v, 1)} for k, v in ranked]


def recent_event_errors(count=5):
    """Latest critical/error entries from the Windows System log (Windows only)."""
    if platform.system() != "Windows":
        return []
    try:
        out = subprocess.run(
            ["wevtutil", "qe", "System", f"/c:{count}", "/rd:true", "/f:text",
             "/q:*[System[(Level=1 or Level=2)]]"],
            capture_output=True, text=True, timeout=8,
        ).stdout
    except Exception:
        return []
    events, cur = [], {}
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("Event["):
            if cur:
                events.append(cur)
            cur = {}
        elif line.startswith("Source:"):
            cur["source"] = line.split(":", 1)[1].strip()
        elif line.startswith("Date:"):
            cur["date"] = line.split(":", 1)[1].strip()
        elif line.startswith("Event ID:"):
            cur["event_id"] = line.split(":", 1)[1].strip()
    if cur:
        events.append(cur)
    return events[:count]


def wifi_signal():
    """Wi-Fi signal strength in percent (Windows only), or None."""
    if platform.system() != "Windows":
        return None
    try:
        out = subprocess.run(["netsh", "wlan", "show", "interfaces"],
                             capture_output=True, text=True, timeout=5).stdout
        m = re.search(r"^\s*Signal\s*:\s*(\d+)%", out, re.M)
        return int(m.group(1)) if m else None
    except Exception:
        return None


def summarize(samples, interval):
    if not samples:
        return {"sample_count": 0, "minutes": 0, "findings": ["No history yet (the recorder just started)."]}
    n = len(samples)
    minutes = round(n * interval / 60, 1)
    down = sum(1 for s in samples if not s["net_ok"])
    drops = sum(1 for prev, cur in zip(samples, samples[1:]) if prev["net_ok"] and not cur["net_ok"])
    lats = [s["latency_ms"] for s in samples if s["latency_ms"] is not None]
    rams = [s["ram"] for s in samples if s["ram"] is not None]
    cpus = [s["cpu"] for s in samples if s["cpu"] is not None]
    findings = []
    if down == n:
        findings.append(f"No connectivity for the entire recorded window ({minutes} min).")
    elif drops:
        findings.append(f"Connectivity dropped {drops} time(s) in the last {minutes} min ({down} failed probes).")
    if lats and max(lats) > 300:
        findings.append(f"Latency spiked to {max(lats)} ms (median {round(statistics.median(lats), 1)} ms).")
    if rams and max(rams) > 90:
        findings.append(f"RAM peaked at {max(rams)}%.")
    if cpus and max(cpus) > 90:
        findings.append(f"CPU peaked at {max(cpus)}%.")
    if not findings:
        findings.append(f"No anomalies in the last {minutes} min.")
    return {
        "sample_count": n, "minutes": minutes, "failed_probes": down, "connectivity_drops": drops,
        "max_latency_ms": max(lats) if lats else None, "peak_ram": max(rams) if rams else None,
        "peak_cpu": max(cpus) if cpus else None, "findings": findings,
    }


class FlightRecorder:
    def __init__(self, interval=5, window_seconds=600):
        self.interval = interval
        self.samples = deque(maxlen=max(1, window_seconds // interval))
        self._stop = threading.Event()
        self._thread = None

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        if psutil:
            psutil.cpu_percent(interval=None)  # prime the counter; the first call always returns 0
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()

    def _loop(self):
        while not self._stop.is_set():
            self.samples.append(self._sample())
            self._stop.wait(self.interval)

    @staticmethod
    def _sample():
        ok, latency = diagnostics.check_internet(timeout=1.5)
        return {"t": int(time.time()), "net_ok": ok, "latency_ms": latency,
                "cpu": diagnostics.check_cpu_usage(), "ram": diagnostics.check_ram_usage()}

    def snapshot(self):
        samples = list(self.samples)
        return {
            "interval_seconds": self.interval,
            "samples": samples,
            "summary": summarize(samples, self.interval),
            "top_processes": top_processes(),
            "event_log_errors": recent_event_errors(),
            "wifi_signal_percent": wifi_signal(),
        }
