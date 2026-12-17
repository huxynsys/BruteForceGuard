"""Standalone collector agent and client helper."""
import json
import sys
from datetime import datetime
from pathlib import Path

AGENT_DIR = Path(__file__).resolve().parents[2] / "collectors" / "agent"
sys.path.insert(0, str(AGENT_DIR))

import bfg_agent  # noqa: E402
from bfg_client import client_ip  # noqa: E402

NOW = datetime(2026, 9, 1, 12, 0, 0)


def test_ssh_failure_and_success():
    failed = bfg_agent.parse_ssh(
        "Sep  1 10:00:01 web01 sshd[123]: Failed password for invalid user bob from 203.0.113.5 port 5022 ssh2", NOW
    )
    assert failed["result"] == "failure"
    assert failed["source_ip"] == "203.0.113.5"
    assert failed["username"] == "bob"
    assert failed["service"] == "ssh"
    ok = bfg_agent.parse_ssh(
        "Sep  1 10:00:09 web01 sshd[123]: Accepted publickey for alice from 203.0.113.5 port 5022 ssh2", NOW
    )
    assert ok["result"] == "success" and ok["username"] == "alice"


def test_ssh_ignores_other_lines_and_bad_ips():
    assert bfg_agent.parse_ssh("Sep  1 10:00:01 web01 cron[1]: Failed password for x from 1.2.3.4 port 1", NOW) is None
    assert bfg_agent.parse_ssh("Sep  1 10:00:01 web01 sshd[1]: Failed password for x from not-an-ip port 1", NOW) is None


LINE = '203.0.113.9 - - [01/Sep/2026:10:00:00 +0000] "POST /login HTTP/1.1" {status} 512 "-" "curl/8"'


def test_web_login_outcomes():
    parse = bfg_agent.make_web_parser("/login")
    assert parse(LINE.format(status=401))["result"] == "failure"
    assert parse(LINE.format(status=302))["result"] == "success"
    assert parse(LINE.format(status=500)) is None
    assert parse(LINE.format(status=404)) is None
    assert parse(LINE.format(status=401).replace("POST", "GET")) is None
    assert parse(LINE.format(status=401).replace("/login", "/other")) is None
    assert bfg_agent.make_web_parser("/login", ok_is_failure=True)(LINE.format(status=200))["result"] == "failure"


class FakeSender:
    def __init__(self, outcomes):
        self.outcomes, self.sent = list(outcomes), []

    def send(self, event):
        self.sent.append(event)
        return self.outcomes.pop(0) if self.outcomes else "ok"


def test_follower_resumes_skips_partial_lines_and_retries(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("")
    state = tmp_path / "state.json"
    parse = lambda line: {"line": line}  # noqa: E731

    follower = bfg_agent.Follower(str(log), state)
    with open(log, "a") as handle:
        handle.write("one\ntwo\npartial")
    sender = FakeSender(["ok", "retry"])
    assert bfg_agent.run_once(follower, parse, sender) is False  # 'two' must be retried
    assert [e["line"] for e in sender.sent] == ["one", "two"]

    resumed = bfg_agent.Follower(str(log), state)  # restart: continues after 'one'
    sender = FakeSender([])
    assert bfg_agent.run_once(resumed, parse, sender) is True
    assert [e["line"] for e in sender.sent] == ["two"]  # 'partial' still waits for its newline

    with open(log, "a") as handle:
        handle.write(" done\n")
    sender = FakeSender([])
    bfg_agent.run_once(resumed, parse, sender)
    assert [e["line"] for e in sender.sent] == ["partial done"]


def test_follower_handles_rotation(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("old1\nold2\n")
    follower = bfg_agent.Follower(str(log), tmp_path / "s.json")
    follower.offset = log.stat().st_size
    log.unlink()
    log.write_text("new1\n")
    sender = FakeSender([])
    bfg_agent.run_once(follower, lambda line: {"line": line}, sender)
    assert [e["line"] for e in sender.sent] == ["new1"]


def test_client_ip_trusts_headers_only_from_trusted_proxies():
    headers = {"X-Forwarded-For": "6.6.6.6, 198.51.100.4, 10.0.0.5"}
    assert client_ip("203.0.113.1", headers) == "203.0.113.1"  # forged header ignored
    assert client_ip("10.0.0.5", headers, {"10.0.0.5"}) == "198.51.100.4"  # right-most untrusted hop
    assert client_ip("10.0.0.5", {"CF-Connecting-IP": "198.51.100.8"}, {"10.0.0.5"}) == "198.51.100.8"
    assert client_ip("10.0.0.5", {"X-Forwarded-For": "garbage"}, {"10.0.0.5"}) == "10.0.0.5"
