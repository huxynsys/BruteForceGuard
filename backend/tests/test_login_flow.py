"""Login flow: sign in, use the session on protected routes, rate limit, sign out.

The dashboard no longer ships static tokens. These tests pin that a login
session alone is enough for the demo path: read alerts, triage, block an IP.
"""
import pytest
from sqlalchemy.orm import Session

from app.core.config import settings
from app.services import auth_service

PASSWORD = "S3cure-demo-pass!"


@pytest.fixture(autouse=True)
def _fresh_rate_limiter():
    auth_service.reset_login_rate_limiter()
    yield
    auth_service.reset_login_rate_limiter()


@pytest.fixture()
def make_user(test_engine):
    def _make(username="admin", role="admin"):
        with Session(bind=test_engine) as s:
            auth_service.create_user(s, username=username, password=PASSWORD, role=role)
            s.commit()

    return _make


def _login(client, username="admin", password=PASSWORD):
    return client.post(
        "/api/v1/auth/login", json={"username": username, "password": password}
    )


def _bearer(client, username="admin"):
    token = _login(client, username).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_login_returns_a_token_and_the_user(client, make_user):
    make_user()
    response = _login(client)
    assert response.status_code == 200
    body = response.json()
    assert body["access_token"]
    assert body["user"] == {"username": "admin", "role": "admin"}


@pytest.mark.parametrize("username,password", [("admin", "wrong"), ("nobody", PASSWORD)])
def test_bad_credentials_get_the_same_401(client, make_user, username, password):
    make_user()
    response = _login(client, username, password)
    assert response.status_code == 401


def test_repeated_failures_are_rate_limited_with_retry_after(client, make_user):
    make_user()
    for _ in range(settings.auth_login_max_failures):
        assert _login(client, password="wrong").status_code == 401
    blocked = _login(client, password="wrong")
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) > 0


def test_rate_limit_applies_even_to_the_correct_password(client, make_user):
    make_user()
    for _ in range(settings.auth_login_max_failures):
        _login(client, password="wrong")
    assert _login(client).status_code == 429


def test_me_reports_the_session_identity(client, make_user):
    make_user("ana", "analyst")
    response = client.get("/api/v1/auth/me", headers=_bearer(client, "ana"))
    assert response.status_code == 200
    assert response.json()["user"]["role"] == "analyst"
    assert response.json()["via"] == "session"


def test_logout_revokes_the_token(client, make_user):
    make_user()
    headers = _bearer(client)
    assert client.post("/api/v1/auth/logout", headers=headers).status_code == 200
    assert client.get("/api/v1/alerts/", headers=headers).status_code == 401


def test_session_can_read_alerts_without_static_tokens(client, make_user, monkeypatch):
    monkeypatch.setattr(settings, "alert_triage_api_tokens", "", raising=False)
    monkeypatch.setattr(settings, "ip_management_api_tokens", "", raising=False)
    make_user()
    assert client.get("/api/v1/alerts/", headers=_bearer(client)).status_code == 200


def test_session_can_triage_an_alert_and_it_is_recorded(
    client, alert_factory, make_user, monkeypatch
):
    monkeypatch.setattr(settings, "alert_triage_api_tokens", "", raising=False)
    alert = alert_factory()
    make_user("ana", "analyst")
    headers = _bearer(client, "ana")
    response = client.patch(
        f"/api/v1/alerts/{alert.id}", json={"status": "acknowledged"}, headers=headers
    )
    assert response.status_code == 200
    assert response.json()["status"] == "acknowledged"
    history = client.get(f"/api/v1/alerts/{alert.id}/history", headers=headers).json()
    assert any("ana" in str(item) for item in history)


def test_session_can_block_an_ip(client, make_user, monkeypatch):
    monkeypatch.setattr(settings, "ip_management_api_tokens", "", raising=False)
    make_user()
    response = client.post(
        "/api/v1/blacklist/",
        json={
            "entry_type": "SINGLE",
            "list_type": "BLOCKLIST",
            "ip_address": "203.0.113.50",
            "description": "demo attacker",
        },
        headers=_bearer(client),
    )
    assert response.status_code == 201
    assert response.json()["ip_address"] == "203.0.113.50"


def test_analyst_session_cannot_read_the_admin_audit_log(client, make_user):
    make_user("ana", "analyst")
    assert client.get("/api/v1/audit/", headers=_bearer(client, "ana")).status_code == 403
