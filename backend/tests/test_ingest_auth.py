"""POST /api/v1/events/ must not be open on a host others can reach."""
from datetime import datetime, timezone

import pytest
from sqlalchemy.orm import Session

from pydantic import ValidationError

from app.core.config import Settings, settings
from app.services import auth_service

EVENT = {
    "timestamp": datetime.now(timezone.utc).isoformat(),
    "source": "test",
    "source_ip": "203.0.113.77",
    "username": "root",
    "result": "failure",
    "service": "ssh",
}
URL = "/api/v1/events/"


def _post(client, token=None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return client.post(URL, json=EVENT, headers=headers)


def test_ingest_stays_open_when_no_tokens_are_configured(client):
    assert _post(client).status_code == 200


@pytest.fixture()
def locked(monkeypatch):
    monkeypatch.setattr(settings, "ingest_api_tokens", "collector-secret, other-secret", raising=False)


def test_missing_token_is_rejected(client, locked):
    response = _post(client)
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_wrong_token_is_rejected(client, locked):
    assert _post(client, "nope").status_code == 401


def test_any_configured_token_is_accepted(client, locked):
    assert _post(client, "collector-secret").status_code == 200
    assert _post(client, "other-secret").status_code == 200


def test_a_rejected_event_is_not_stored(client, locked, reader_headers):
    _post(client, "nope")
    assert client.get(URL, headers=reader_headers).json() == []


def test_a_login_session_may_also_submit(client, locked, test_engine):
    auth_service.reset_login_rate_limiter()
    with Session(bind=test_engine) as s:
        auth_service.create_user(s, username="admin", password="Demo-pass-123!", role="admin")
        s.commit()
    token = client.post(
        "/api/v1/auth/login", json={"username": "admin", "password": "Demo-pass-123!"}
    ).json()["access_token"]
    assert _post(client, token).status_code == 200


def test_static_triage_tokens_do_not_grant_ingest(client, locked):
    assert _post(client, "test-token").status_code == 401  # a valid read/triage token


PROD = dict(
    app_env="production",
    cors_allowed_origins="https://bfg.example.com",
    database_url="postgresql+psycopg://bfg_user:S3cr3t-value@postgres:5432/bruteforceguard",
)


def test_production_rejects_the_sample_database_password():
    bad = {**PROD, "database_url": PROD["database_url"].replace("S3cr3t-value", "change-this-password")}
    with pytest.raises(ValidationError, match="DATABASE_URL"):
        Settings(**bad)


def test_production_rejects_the_sample_admin_password():
    with pytest.raises(ValidationError, match="AUTH_BOOTSTRAP_ADMIN_PASSWORD"):
        Settings(**PROD, auth_bootstrap_admin_password="change-this-bootstrap-password")


def test_production_accepts_real_secrets():
    assert Settings(**PROD, auth_bootstrap_admin_password="a-real-long-password").is_production


def test_non_ascii_bearer_token_is_a_401_not_a_500(client, locked):
    response = client.post(URL, json=EVENT, headers={"Authorization": "Bearer caf\xe9".encode("latin-1")})
    assert response.status_code == 401


def test_non_ascii_metrics_token_is_a_401_not_a_500(client, monkeypatch):
    monkeypatch.setattr(settings, "metrics_token", "scrape-secret", raising=False)
    response = client.get("/metrics", headers={"Authorization": "Bearer caf\xe9".encode("latin-1")})
    assert response.status_code == 401


def test_production_placeholder_check_ignores_case():
    bad = {**PROD, "database_url": PROD["database_url"].replace("S3cr3t-value", "CHANGE-THIS-password")}
    with pytest.raises(ValidationError, match="DATABASE_URL"):
        Settings(**bad)


def test_production_warns_when_ingest_is_open(client, monkeypatch, caplog):
    import logging

    from app.main import app, lifespan

    monkeypatch.setattr(settings, "app_env", "production", raising=False)
    monkeypatch.setattr(settings, "ingest_api_tokens", "", raising=False)

    import asyncio

    async def run():
        async with lifespan(app):
            pass

    with caplog.at_level(logging.WARNING):
        asyncio.run(run())
    assert "INGEST_API_TOKENS is empty" in caplog.text
