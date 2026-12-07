"""The demo seeder must produce the alerts the demo script promises."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import seed_demo  # noqa: E402

from app.schemas.auth_event import AuthEventCreate  # noqa: E402


def test_every_seeded_event_passes_the_api_schema():
    for events in seed_demo.build_scenarios().values():
        for event in events:
            AuthEventCreate(**event)


def test_seeder_uses_only_documentation_addresses():
    for events in seed_demo.build_scenarios().values():
        assert all(e["source_ip"].startswith("203.0.113.") for e in events)


def test_cli_dry_run_sends_nothing(capsys):
    assert seed_demo.main(["--dry-run", "--scenario", "brute"]) == 0
    assert "203.0.113.20" in capsys.readouterr().out


def test_cli_reports_an_unreachable_server(capsys):
    code = seed_demo.main(["--base-url", "http://127.0.0.1:9", "--delay", "0", "--scenario", "brute"])
    assert code == 1
    assert "cannot reach" in capsys.readouterr().err


@pytest.fixture()
def seeded(client, reader_headers):
    for events in seed_demo.build_scenarios().values():
        for event in events:
            assert client.post("/api/v1/events/", json=event).status_code == 200
    return client.get("/api/v1/alerts/", headers=reader_headers).json()


def _alerts(body):
    return body["items"] if isinstance(body, dict) else body


def test_spray_produces_a_password_spraying_alert(seeded):
    spray = [a for a in _alerts(seeded) if a["source_ip"] == seed_demo.SPRAY_IP]
    assert any(a["alert_type"] == "password_spraying" for a in spray)


def test_brute_force_produces_a_single_account_alert(seeded):
    brute = [a for a in _alerts(seeded) if a["source_ip"] == seed_demo.BRUTE_IP]
    assert any(a["alert_type"] == "single_account_bruteforce" for a in brute)


def test_takeover_produces_a_critical_failed_then_success_alert(seeded):
    hits = [
        a
        for a in _alerts(seeded)
        if a["source_ip"] == seed_demo.TAKEOVER_IP and a["alert_type"] == "failed_then_success"
    ]
    assert hits and hits[0]["severity"] == "critical"


def test_running_twice_does_not_break_and_merges_alerts(client, reader_headers, seeded):
    before = len(_alerts(seeded))
    for events in seed_demo.build_scenarios().values():
        for event in events:
            assert client.post("/api/v1/events/", json=event).status_code == 200
    after = len(_alerts(client.get("/api/v1/alerts/", headers=reader_headers).json()))
    assert after <= before + 3


def test_attack_sessions_are_created(seeded, client, reader_headers):
    response = client.get("/api/v1/attack-sessions/", headers=reader_headers)
    assert response.status_code == 200
    body = response.json()
    sessions = body["items"] if isinstance(body, dict) else body
    assert len(sessions) >= 1


def test_seeder_sends_the_ingest_token_only_when_given(monkeypatch):
    seen = []

    class _Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return b"{}"

    monkeypatch.setattr(seed_demo.urllib.request, "urlopen", lambda req, timeout=0: seen.append(req) or _Resp())
    event = seed_demo.build_scenarios()["brute"][0]
    seed_demo.post_event("http://x", event, token="abc")
    seed_demo.post_event("http://x", event)
    assert seen[0].get_header("Authorization") == "Bearer abc"
    assert seen[1].get_header("Authorization") is None
