#!/usr/bin/env python3
"""Replay a scripted attack against a running BruteForceGuard for the demo.

    python scripts/seed_demo.py                       # all scenarios, localhost:8080
    python scripts/seed_demo.py --base-url http://localhost:8000 --delay 0.5
    python scripts/seed_demo.py --scenario spray --dry-run

Standard library only. Attacker addresses come from 203.0.113.0/24 (reserved
for documentation), so no real IP appears in the repo or the demo.
Running it twice is safe: repeat detections merge into the existing alerts.
To start from a clean slate, recreate the database volume.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

TARGET_IP = "10.0.0.5"
TARGET_HOST = "demo-ssh01"

SPRAY_IP = "203.0.113.10"
BRUTE_IP = "203.0.113.20"
TAKEOVER_IP = "203.0.113.30"

SPRAY_USERS = ["admin", "root", "test", "oracle", "postgres", "deploy"]


def _event(ts: datetime, ip: str, user: str, result: str) -> dict:
    return {
        "timestamp": ts.isoformat().replace("+00:00", "Z"),
        "source": "demo",
        "source_ip": ip,
        "destination_ip": TARGET_IP,
        "username": user,
        "result": result,
        "service": "ssh",
        "port": 22,
        "hostname": TARGET_HOST,
        "event_id": "demo_login_" + result,
    }


def _steps(ip: str, plan: list[tuple[str, str]], end: datetime) -> list[dict]:
    """Space the (user, result) steps one second apart, the last one at `end`."""
    start = end - timedelta(seconds=len(plan) - 1)
    return [
        _event(start + timedelta(seconds=i), ip, user, result)
        for i, (user, result) in enumerate(plan)
    ]


def build_scenarios(now: datetime | None = None) -> dict[str, list[dict]]:
    """Return the events of each scenario, timestamped to end at `now`."""
    now = now or datetime.now(timezone.utc)
    spray = [(u, "failure") for u in SPRAY_USERS for _ in range(2)]
    brute = [("root", "failure")] * 8
    takeover = [("deploy", "failure")] * 4 + [("deploy", "success")]
    return {
        "spray": _steps(SPRAY_IP, spray, now - timedelta(seconds=40)),
        "brute": _steps(BRUTE_IP, brute, now - timedelta(seconds=20)),
        "takeover": _steps(TAKEOVER_IP, takeover, now),
    }


def post_event(base_url: str, event: dict, timeout: float = 10.0, token: str | None = None) -> None:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(
        base_url.rstrip("/") + "/api/v1/events/",
        data=json.dumps(event).encode(),
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        response.read()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--base-url", default="http://localhost:8080")
    parser.add_argument("--scenario", default="all", choices=["all", "spray", "brute", "takeover"])
    parser.add_argument("--delay", type=float, default=0.3, help="seconds between events")
    parser.add_argument(
        "--token",
        default=os.environ.get("BFG_INGEST_TOKEN"),
        help="ingest token (env BFG_INGEST_TOKEN); needed when INGEST_API_TOKENS is set",
    )
    parser.add_argument("--dry-run", action="store_true", help="print events, send nothing")
    args = parser.parse_args(argv)

    scenarios = build_scenarios()
    names = list(scenarios) if args.scenario == "all" else [args.scenario]
    for name in names:
        events = scenarios[name]
        print(f"[{name}] {len(events)} events from {events[0]['source_ip']}")
        for event in events:
            if args.dry_run:
                print(json.dumps(event))
                continue
            try:
                post_event(args.base_url, event, token=args.token)
            except urllib.error.HTTPError as exc:
                print(f"  rejected: HTTP {exc.code} {exc.read().decode()[:120]}", file=sys.stderr)
                return 1
            except (urllib.error.URLError, OSError) as exc:
                print(f"  cannot reach {args.base_url}: {exc}", file=sys.stderr)
                return 1
            time.sleep(args.delay)
    print("done. Open the dashboard and watch the alerts appear.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
