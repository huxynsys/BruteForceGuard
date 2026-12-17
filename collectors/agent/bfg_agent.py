#!/usr/bin/env python3
"""Follow a log file and send each login attempt to BruteForceGuard.

Standard library only.  Configure with environment variables:

    BFG_URL      https://bfg.example.com
    BFG_TOKEN    the token shown once when you registered the system
    BFG_SOURCE   the system name you registered (the token only works for it)

Usage:

    bfg_agent.py ssh /var/log/auth.log            # sshd (Debian/Ubuntu); /var/log/secure on RHEL
    bfg_agent.py web /var/log/nginx/access.log --login-path /login

``web`` reads nginx/Apache "combined" access logs.  A POST to the login path
is a failure when the status is 401/403/422 (or 200 when --ok-is-failure is
given, for apps that re-render the form on a bad password) and a success on
2xx/3xx otherwise.

The agent remembers how far it has read (``--state``), survives log rotation,
and retries failed sends with backoff, so no attempt is lost during an outage.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path

log = logging.getLogger("bfg_agent")

# ---------------------------------------------------------------- parsers

_SSH = re.compile(
    r"(?P<what>Failed|Accepted) (?P<method>password|publickey|keyboard-interactive/pam) for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
_SSH_INVALID = re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>\S+)")


def _syslog_time(month: str, day: str, clock: str, now: datetime | None = None) -> str:
    now = now or datetime.now()
    parsed = datetime.strptime(f"{now.year} {month} {day} {clock}", "%Y %b %d %H:%M:%S")
    if (parsed - now).days > 1:  # a December line read in January
        parsed = parsed.replace(year=now.year - 1)
    return parsed.astimezone().isoformat()


def parse_ssh(line: str, now: datetime | None = None) -> dict | None:
    parts = line.split(maxsplit=4)
    if len(parts) < 5 or "sshd" not in parts[4].split(":", 1)[0]:
        return None
    match = _SSH.search(parts[4])
    if match is None:
        return None
    try:
        ip_address(match["ip"])
        stamp = _syslog_time(parts[0], parts[1], parts[2], now)
    except ValueError:
        return None
    return {
        "timestamp": stamp,
        "source_ip": match["ip"],
        "username": match["user"],
        "result": "failure" if match["what"] == "Failed" else "success",
        "service": "ssh",
        "port": int(match["port"]),
        "hostname": parts[3],
    }


_WEB = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" '
    r'(?P<status>\d{3}) \S+(?: "[^"]*" "(?P<agent>[^"]*)")?'
)


def make_web_parser(login_path: str, ok_is_failure: bool = False):
    def parse_web(line: str, now: datetime | None = None) -> dict | None:
        match = _WEB.match(line)
        if match is None or match["method"] != "POST":
            return None
        if match["path"].split("?", 1)[0] != login_path:
            return None
        try:
            ip_address(match["ip"])
            stamp = datetime.strptime(match["time"], "%d/%b/%Y:%H:%M:%S %z").isoformat()
        except ValueError:
            return None
        status = int(match["status"])
        failed = status in (401, 403, 422) or (ok_is_failure and status == 200)
        if status >= 500 or (not failed and status >= 400):
            return None  # server errors and unrelated client errors are not login outcomes
        event = {
            "timestamp": stamp,
            "source_ip": match["ip"],
            "result": "failure" if failed else "success",
            "service": "web",
        }
        if match["agent"] and match["agent"] != "-":
            event["user_agent"] = match["agent"][:500]
        return event

    return parse_web


# ---------------------------------------------------------------- sending


class Sender:
    def __init__(self, url: str, token: str, source: str, timeout: float = 10.0):
        self.endpoint = url.rstrip("/") + "/api/v1/events/"
        self.token = token
        self.source = source
        self.timeout = timeout

    def send(self, event: dict) -> str:
        """Return 'ok', 'drop' (permanent rejection) or 'retry' (try again later)."""
        body = json.dumps({**event, "source": self.source}).encode()
        request = urllib.request.Request(
            self.endpoint,
            data=body,
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.token}"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout):
                return "ok"
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                log.error("BruteForceGuard rejected the token or source (HTTP %s); check BFG_TOKEN and BFG_SOURCE", exc.code)
                return "retry"  # keep the data; an admin may fix the token
            if exc.code == 429 or exc.code >= 500:
                return "retry"
            log.warning("event dropped, rejected with HTTP %s", exc.code)
            return "drop"
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            log.warning("cannot reach BruteForceGuard: %s", exc)
            return "retry"


# ---------------------------------------------------------------- following


class Follower:
    """Read new complete lines of a file; remember the offset; handle rotation."""

    def __init__(self, path: str, state_path: Path):
        self.path = path
        self.state_path = state_path
        self.inode, self.offset = self._load()

    def _load(self) -> tuple[int | None, int]:
        try:
            data = json.loads(self.state_path.read_text())
            if data.get("path") == self.path:
                return data["inode"], int(data["offset"])
        except (OSError, ValueError, KeyError):
            pass
        try:  # first run: start at the end, do not replay old history
            stat = os.stat(self.path)
            return stat.st_ino, stat.st_size
        except OSError:
            return None, 0

    def save(self) -> None:
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"path": self.path, "inode": self.inode, "offset": self.offset}))
        os.replace(tmp, self.state_path)

    def read_lines(self, limit: int = 500) -> list[tuple[str, int]]:
        """Return up to ``limit`` (line, offset-after-line) pairs."""
        try:
            stat = os.stat(self.path)
        except OSError:
            return []
        if stat.st_ino != self.inode or stat.st_size < self.offset:
            self.inode, self.offset = stat.st_ino, 0  # rotated or truncated
        out: list[tuple[str, int]] = []
        with open(self.path, "rb") as handle:
            handle.seek(self.offset)
            position = self.offset
            for raw in handle:
                if not raw.endswith(b"\n"):
                    break  # partial line; wait for the rest
                position += len(raw)
                out.append((raw.decode("utf-8", "replace").rstrip("\n"), position))
                if len(out) >= limit:
                    break
        return out


def run_once(follower: Follower, parse, sender: Sender) -> bool:
    """Process the available lines. Returns False when a send must be retried."""
    for line, end in follower.read_lines():
        event = parse(line)
        if event is not None:
            outcome = sender.send(event)
            if outcome == "retry":
                return False
        follower.offset = end
        follower.save()
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("kind", choices=["ssh", "web"])
    parser.add_argument("logfile")
    parser.add_argument("--login-path", default="/login", help="web: path of the login POST")
    parser.add_argument("--ok-is-failure", action="store_true", help="web: treat HTTP 200 on the login POST as a failure")
    parser.add_argument("--state", help="file that remembers the read position")
    parser.add_argument("--interval", type=float, default=2.0)
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    url, token, source = (os.environ.get(k, "") for k in ("BFG_URL", "BFG_TOKEN", "BFG_SOURCE"))
    if not (url and token and source):
        print("Set BFG_URL, BFG_TOKEN and BFG_SOURCE.", file=sys.stderr)
        return 2
    if args.state:
        state = Path(args.state)
    else:
        state = Path.home() / f".bfg-state-{Path(args.logfile).name}"
    parse = parse_ssh if args.kind == "ssh" else make_web_parser(args.login_path, args.ok_is_failure)
    follower = Follower(args.logfile, state)
    sender = Sender(url, token, source)
    delay = args.interval
    log.info("following %s as '%s' -> %s", args.logfile, source, url)
    while True:
        try:
            ok = run_once(follower, parse, sender)
        except Exception:
            log.exception("unexpected error; continuing")
            ok = False
        delay = args.interval if ok else min(delay * 2, 60.0)
        time.sleep(delay)


if __name__ == "__main__":
    sys.exit(main())
