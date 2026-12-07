"""The whole demo, end to end, using only a login session (no static tokens).

log in -> replay the attack -> alerts appear -> open one (risk, MITRE, evidence,
session) -> triage it -> block the attacker -> everything is in the audit log.
If this test is green, the demo path works. Keep it green.
"""
import sys
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from app.core.config import settings
from app.services import auth_service

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import seed_demo  # noqa: E402


def _items(body):
    return body["items"] if isinstance(body, dict) else body


@pytest.fixture()
def admin(client, test_engine, monkeypatch):
    monkeypatch.setattr(settings, "alert_triage_api_tokens", "", raising=False)
    monkeypatch.setattr(settings, "ip_management_api_tokens", "", raising=False)
    auth_service.reset_login_rate_limiter()
    with Session(bind=test_engine) as s:
        auth_service.create_user(s, username="admin", password="Demo-pass-123!", role="admin")
        s.commit()
    response = client.post(
        "/api/v1/auth/login", json={"username": "admin", "password": "Demo-pass-123!"}
    )
    assert response.status_code == 200
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def test_full_demo_flow(client, admin):
    # Step 2: replay the scripted attack (the same code the seeder CLI uses).
    for events in seed_demo.build_scenarios().values():
        for event in events:
            assert client.post("/api/v1/events/", json=event).status_code == 200

    # Step 3: alerts exist for all three scenarios, each with risk and MITRE.
    alerts = _items(client.get("/api/v1/alerts/", headers=admin).json())
    by_ip = {a["source_ip"]: a for a in alerts}
    assert {seed_demo.SPRAY_IP, seed_demo.BRUTE_IP, seed_demo.TAKEOVER_IP} <= set(by_ip)
    assert all(a["risk_score"] > 0 and a["mitre_technique"] for a in alerts)

    # Step 4: the critical alert opens with evidence, explanation and a session.
    target = by_ip[seed_demo.TAKEOVER_IP]
    detail = client.get(f"/api/v1/alerts/{target['id']}", headers=admin).json()
    assert detail["severity"] == "critical"
    assert detail["evidence"] and detail["explanation"]
    assert detail["session_id"] is not None
    session = client.get(f"/api/v1/attack-sessions/{detail['session_id']}", headers=admin)
    assert session.status_code == 200

    # Step 5: triage persists and is attributed to the logged-in user.
    patched = client.patch(
        f"/api/v1/alerts/{target['id']}", json={"status": "acknowledged"}, headers=admin
    )
    assert patched.status_code == 200
    reread = client.get(f"/api/v1/alerts/{target['id']}", headers=admin).json()
    assert reread["status"] == "acknowledged"
    assert reread["status_updated_by"] == "admin"

    # Step 6: block the attacker, and see it listed.
    blocked = client.post(
        "/api/v1/blacklist/",
        json={
            "entry_type": "SINGLE",
            "list_type": "BLOCKLIST",
            "ip_address": seed_demo.TAKEOVER_IP,
            "description": f"Blocked from alert #{target['id']}",
        },
        headers=admin,
    )
    assert blocked.status_code == 201
    listed = _items(client.get("/api/v1/blacklist/", headers=admin).json())
    assert seed_demo.TAKEOVER_IP in {str(e["ip_address"]) for e in listed}

    # The admin audit log records the block.
    audit = client.get("/api/v1/audit/", headers=admin)
    assert audit.status_code == 200
    assert "ip.blocklist.add" in audit.text


def test_demo_requires_login(client):
    assert client.get("/api/v1/alerts/").status_code == 401
    assert client.get("/api/v1/blacklist/").status_code == 401
