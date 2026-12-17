"""Protected systems: who may integrate, token binding, blocklist feed."""
import pytest

from app.core.config import settings

SYSTEM = {"name": "shop", "domain": "Shop.Example.com", "service": "web"}


def _event(**overrides):
    payload = {
        "timestamp": "2026-09-01T10:00:00Z",
        "source": "shop",
        "source_ip": "198.51.100.7",
        "username": "alice",
        "result": "failure",
    }
    payload.update(overrides)
    return payload


def _create(client, admin_headers, **overrides):
    return client.post("/api/v1/systems/", json={**SYSTEM, **overrides}, headers=admin_headers)


def _bearer(token):
    return {"Authorization": f"Bearer {token}"}


# --- who may integrate -------------------------------------------------------

def test_anonymous_cannot_register(client):
    assert client.post("/api/v1/systems/", json=SYSTEM).status_code in (401, 503)


def test_analyst_cannot_register_or_list(client, analyst_headers):
    assert client.post("/api/v1/systems/", json=SYSTEM, headers=analyst_headers).status_code == 403
    assert client.get("/api/v1/systems/", headers=analyst_headers).status_code == 403


def test_admin_registers_and_token_is_shown_once(client, admin_headers):
    response = _create(client, admin_headers)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["domain"] == "shop.example.com"
    assert body["token"].startswith("bfg_")
    listed = client.get("/api/v1/systems/", headers=admin_headers).json()
    assert len(listed) == 1
    assert "token" not in listed[0]
    assert "token_hash" not in listed[0]


def test_duplicate_name_or_domain_is_rejected(client, admin_headers):
    assert _create(client, admin_headers).status_code == 201
    assert _create(client, admin_headers).status_code == 409
    assert _create(client, admin_headers, name="other").status_code == 409


@pytest.mark.parametrize(
    "domain", ["https://a.example.com", "a.example.com/path", "*.example.com", "a b.com", "a.com:443", ""]
)
def test_bad_domains_are_rejected(client, admin_headers, domain):
    assert _create(client, admin_headers, domain=domain).status_code == 422


def test_domain_allowlist_blocks_foreign_domains(client, admin_headers, monkeypatch):
    monkeypatch.setattr(settings, "protected_domain_allowlist", "example.com", raising=False)
    assert _create(client, admin_headers, domain="app.example.com", name="a").status_code == 201
    assert _create(client, admin_headers, domain="example.com", name="b").status_code == 201
    assert _create(client, admin_headers, domain="victim.org", name="c").status_code == 403
    assert _create(client, admin_headers, domain="badexample.com", name="d").status_code == 403


def test_registration_is_audited_without_the_token(client, admin_headers):
    token = _create(client, admin_headers).json()["token"]
    audit = client.get("/api/v1/audit/", headers=admin_headers)
    assert audit.status_code == 200
    assert "system.create" in audit.text
    assert token not in audit.text


# --- ingest binding ----------------------------------------------------------

def test_system_token_ingests_and_defaults_service_and_hostname(client, admin_headers, reader_headers):
    token = _create(client, admin_headers).json()["token"]
    response = client.post("/api/v1/events/", json=_event(), headers=_bearer(token))
    assert response.status_code == 200, response.text
    assert response.json()["service"] == "web"
    assert response.json()["hostname"] == "shop.example.com"
    system = client.get("/api/v1/systems/", headers=admin_headers).json()[0]
    assert system["event_count"] == 1
    assert system["last_event_at"] is not None


def test_system_token_cannot_report_for_another_source(client, admin_headers):
    token = _create(client, admin_headers).json()["token"]
    response = client.post("/api/v1/events/", json=_event(source="other"), headers=_bearer(token))
    assert response.status_code == 403


def test_ingest_is_closed_once_a_system_exists(client, admin_headers):
    assert client.post("/api/v1/events/", json=_event()).status_code == 200  # open demo mode
    _create(client, admin_headers)
    assert client.post("/api/v1/events/", json=_event()).status_code == 401
    assert client.post("/api/v1/events/", json=_event(), headers=_bearer("bfg_wrong")).status_code == 401


def test_revoked_and_rotated_tokens_stop_working(client, admin_headers):
    created = _create(client, admin_headers).json()
    old, system_id = created["token"], created["id"]
    assert client.post("/api/v1/events/", json=_event(), headers=_bearer(old)).status_code == 200

    rotated = client.post(f"/api/v1/systems/{system_id}/rotate", headers=admin_headers).json()
    assert client.post("/api/v1/events/", json=_event(), headers=_bearer(old)).status_code == 401
    new = rotated["token"]
    assert client.post("/api/v1/events/", json=_event(), headers=_bearer(new)).status_code == 200

    revoked = client.post(f"/api/v1/systems/{system_id}/revoke", headers=admin_headers)
    assert revoked.status_code == 200 and revoked.json()["is_active"] is False
    assert client.post("/api/v1/events/", json=_event(), headers=_bearer(new)).status_code == 401


def test_analyst_cannot_rotate_or_revoke(client, admin_headers, analyst_headers):
    system_id = _create(client, admin_headers).json()["id"]
    assert client.post(f"/api/v1/systems/{system_id}/rotate", headers=analyst_headers).status_code == 403
    assert client.post(f"/api/v1/systems/{system_id}/revoke", headers=analyst_headers).status_code == 403


# --- blocklist feed ----------------------------------------------------------

def _block(client, admin_headers, **entry):
    body = {"list_type": "BLOCKLIST", "entry_type": "SINGLE", **entry}
    headers = {"Authorization": "Bearer ipm-token", "X-User-Id": "admin"}
    response = client.post("/api/v1/blacklist/", json=body, headers=headers)
    assert response.status_code == 201, response.text


def test_feed_requires_credentials(client):
    assert client.get("/api/v1/feed/blocklist").status_code == 401
    assert client.get("/api/v1/feed/check", params={"ip": "1.2.3.4"}).status_code == 401


def test_feed_formats_and_check(client, admin_headers, monkeypatch):
    monkeypatch.setattr(settings, "ip_management_api_tokens", "ipm-token", raising=False)
    token = _create(client, admin_headers).json()["token"]
    _block(client, admin_headers, ip_address="203.0.113.9")
    _block(client, admin_headers, entry_type="RANGE", ip_network="198.51.100.0/24")

    text = client.get("/api/v1/feed/blocklist", headers=_bearer(token))
    assert text.status_code == 200
    assert "203.0.113.9/32" in text.text.splitlines()
    assert "198.51.100.0/24" in text.text.splitlines()

    nginx = client.get("/api/v1/feed/blocklist", params={"format": "nginx"}, headers=_bearer(token))
    assert "deny 203.0.113.9/32;" in nginx.text

    as_json = client.get("/api/v1/feed/blocklist", params={"format": "json"}, headers=_bearer(token)).json()
    assert "203.0.113.9/32" in as_json["networks"]

    assert client.get("/api/v1/feed/check", params={"ip": "203.0.113.9"}, headers=_bearer(token)).status_code == 403
    assert client.get("/api/v1/feed/check", params={"ip": "192.0.2.1"}, headers=_bearer(token)).status_code == 200
    assert client.get("/api/v1/feed/check", params={"ip": "nope"}, headers=_bearer(token)).status_code == 422


def test_revoked_token_cannot_read_feed(client, admin_headers):
    created = _create(client, admin_headers).json()
    client.post(f"/api/v1/systems/{created['id']}/revoke", headers=admin_headers)
    assert client.get("/api/v1/feed/blocklist", headers=_bearer(created["token"])).status_code == 401
