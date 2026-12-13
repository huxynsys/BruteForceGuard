#!/usr/bin/env python3
"""Smoke-test a RUNNING stack (real PostgreSQL behind Nginx), end to end.

    python scripts/smoke_stack.py --base-url http://localhost:8080 --password '<admin password>'

The unit tests run on SQLite, which accepts SQL and types that PostgreSQL
rejects. This script signs in, replays the demo attack, and requests every
page's API. Any 4xx/5xx on those calls is a bug the unit tests cannot see.
Exit code 0 means every check passed. Standard library only.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import seed_demo  # noqa: E402

LIST_ENDPOINTS = [
    "/health",
    "/health/ready",
    "/health/status",
    "/api/v1/alerts/",
    "/api/v1/alerts/stats",
    "/api/v1/events/",
    "/api/v1/events/groups?sort=recent&skip=0&limit=20&events_limit=50",
    "/api/v1/events/groups?search=203.0.113",
    "/api/v1/attack-sessions/",
    "/api/v1/attack-sessions/stats/active",
    "/api/v1/dashboard/summary",
    "/api/v1/dashboard/analytics",
    "/api/v1/blacklist/?limit=100",
    "/api/v1/audit/",
    "/api/v1/config/",
    "/api/v1/live/updates",
    "/api/v1/intelligence/ip/203.0.113.30",
    "/api/v1/intelligence/mitre",
]


class Client:
    def __init__(self, base: str, token: str | None = None):
        self.base, self.token = base.rstrip("/"), token

    def call(self, method: str, path: str, body: dict | None = None):
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                raw = response.read().decode()
                return response.status, response.headers.get("Content-Type", ""), raw
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers.get("Content-Type", ""), exc.read().decode()[:200]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--base-url", default="http://localhost:8080")
    parser.add_argument("--username", default="admin")
    parser.add_argument("--password", default=os.environ.get("BFG_ADMIN_PASSWORD", ""))
    parser.add_argument("--ingest-token", default=os.environ.get("BFG_INGEST_TOKEN"))
    parser.add_argument("--no-seed", action="store_true", help="skip replaying the demo attack")
    args = parser.parse_args(argv)
    failures: list[str] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        print(f"{'PASS' if ok else 'FAIL'}  {name} {detail}".rstrip())
        if not ok:
            failures.append(name)

    anon = Client(args.base_url)
    status, _, _ = anon.call("GET", "/api/v1/alerts/")
    check("anonymous API access is rejected", status == 401, f"(got {status})")
    if args.ingest_token:
        status, _, _ = anon.call("POST", "/api/v1/events/", seed_demo.build_scenarios()["brute"][0])
        check("anonymous event ingest is rejected", status == 401, f"(got {status})")

    status, _, raw = anon.call("POST", "/api/v1/auth/login", {"username": args.username, "password": args.password})
    check("admin login", status == 200, f"(got {status})")
    if status != 200:
        return 1
    client = Client(args.base_url, json.loads(raw)["access_token"])

    if not args.no_seed:
        seed_args = ["--base-url", args.base_url, "--delay", "0.05"]
        if args.ingest_token:
            seed_args += ["--token", args.ingest_token]
        code = seed_demo.main(seed_args)
        check("seeder ran", code == 0)

    for path in LIST_ENDPOINTS:
        status, ctype, raw = client.call("GET", path)
        is_json = "json" in ctype
        check(f"GET {path.split('?')[0]}", status == 200 and is_json, f"(HTTP {status}, {ctype or 'no type'})")

    status, _, raw = client.call("GET", "/api/v1/alerts/")
    alerts = json.loads(raw) if status == 200 else []
    alerts = alerts["items"] if isinstance(alerts, dict) else alerts
    check("alerts exist after seeding", len(alerts) >= 3, f"({len(alerts)} found)")
    if alerts:
        first = alerts[0]
        status, _, _ = client.call("GET", f"/api/v1/alerts/{first['id']}")
        check("alert detail", status == 200)
        status, _, _ = client.call("GET", f"/api/v1/alerts/{first['id']}/history")
        check("alert history", status == 200)
        open_alerts = [a for a in alerts if a.get("status") == "open"]
        if open_alerts:
            status, _, _ = client.call("PATCH", f"/api/v1/alerts/{open_alerts[0]['id']}", {"status": "acknowledged"})
            check("triage an alert", status == 200, f"(HTTP {status})")
        else:
            print("SKIP  triage an alert (no open alert left; recreate the stack to reset)")
        if first.get("session_id"):
            status, _, _ = client.call("GET", f"/api/v1/attack-sessions/{first['session_id']}")
            check("attack session detail", status == 200)

    # Demo step 6: block the takeover attacker and see it listed (409 = already blocked).
    status, _, _ = client.call("POST", "/api/v1/blacklist/", {
        "entry_type": "SINGLE", "list_type": "BLOCKLIST",
        "ip_address": seed_demo.TAKEOVER_IP, "description": "smoke test",
    })
    check("block an IP", status in (201, 409), f"(HTTP {status})")
    status, _, raw = client.call("GET", "/api/v1/blacklist/?limit=100")
    listed = status == 200 and seed_demo.TAKEOVER_IP in raw
    check("blocked IP is listed", listed)
    status, ctype, raw = client.call("GET", "/api/v1/alerts/export?severity=critical")
    check("CSV export", status == 200 and "csv" in ctype and raw.startswith("id,created_at"), f"(HTTP {status})")

    print(f"\n{len(failures)} failed" if failures else "\nall checks passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
