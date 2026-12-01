"""Demo helper: simulates several office PCs hitting the same DNS fault so you can watch
DeskBridge detect an incident, link the tickets and warn other clients.

    python server.py seed-demo
    python server.py serve                       # in another terminal
    python simulate_incident.py                  # then open the IT console as tech1
"""
import argparse
from datetime import datetime

from api_client import ApiClient, ServerError


def fake_report(hostname):
    return {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "hostname": hostname,
        "os_info": "Windows 11",
        "telemetry": {"internet_connected": True, "dns_working": False, "latency_ms": 24.0,
                      "disk_free_percent": 41.0, "disk_free_gb": 180.0, "ram_usage_percent": 52.0, "cpu_percent": 9.0},
        "diagnosis": {
            "error_code": "NET-DNS-204", "itil_category": "Network & Connectivity", "priority": "P2 - High",
            "summary": "Internet is reachable, but DNS name resolution failed.",
            "can_self_fix": True, "self_fix_steps": [],
        },
    }


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--server", default=None)
    p.add_argument("--user", default="client1")
    p.add_argument("--password", default="pass1234")
    p.add_argument("--count", type=int, default=4)
    args = p.parse_args()

    api = ApiClient(args.server)
    try:
        api.token = api.post("/api/login", {"username": args.user, "password": args.password})["token"]
        for i in range(1, args.count + 1):
            host = f"PC-FIN-{i:02d}"
            res = api.post("/api/tickets", {"report": fake_report(host), "support_mode": "Voice / Video Walkthrough"})
            inc = res["incident"]["title"] if res.get("incident") else "no incident yet"
            print(f"{host}: ticket {res['ticket_id']} -> {inc}")
    except ServerError as e:
        raise SystemExit(f"Error: {e}")


if __name__ == "__main__":
    main()
