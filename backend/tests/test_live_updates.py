"""Live change feed contract (`GET /api/v1/live/updates`).

Verifies the cursor semantics the near-real-time dashboard relies on:

* authentication is required (``require_reader``);
* a bootstrap call (no ``since``) returns the cursor **without** replaying
  history, so a fresh client never sees a flood of old items;
* each section reports exactly the rows changed after the caller's cursor;
* the documented overlap window re-delivers boundary rows (the client's
  deduplication store owns suppressing them - see frontend
  ``liveConnection``);
* sections are capped and truncation is flagged so clients know when to
  refresh a view instead of merging a partial delta.
"""

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from app.models import BlacklistedIP, IPListType

URL = "/api/v1/live/updates"

NOW = datetime.now(timezone.utc).replace(microsecond=0)


def _get(client: TestClient, params: dict | None = None, *, headers=None):
    response = client.get(URL, params=params or {}, headers=headers)
    assert response.status_code == 200, response.text
    return response.json()


def _iso(dt: datetime) -> str:
    return dt.isoformat()


# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------


def test_live_updates_require_authentication(client: TestClient):
    response = client.get(URL)
    assert response.status_code == 401


def test_any_reader_principal_can_poll(client: TestClient, reader_headers):
    body = _get(client, headers=reader_headers)
    assert body["counts"] == {
        "events": 0,
        "alerts_new": 0,
        "alerts_status": 0,
        "sessions": 0,
        "blacklist": 0,
    }


# ---------------------------------------------------------------------------
# Bootstrap
# ---------------------------------------------------------------------------


def test_bootstrap_returns_a_cursor_without_replaying_history(
    client, event_factory, alert_factory, reader_headers
):
    """No `since` -> empty sections even with existing rows (no flood)."""
    event_factory(NOW - timedelta(hours=1))
    alert_factory()

    body = _get(client, headers=reader_headers)

    assert body["cursor_since"] is None
    assert body["events"] == []
    assert body["alerts_new"] == []
    # The cursor to use for the next poll is the server clock, not ours.
    assert datetime.fromisoformat(body["server_time"]) > NOW - timedelta(minutes=5)


def test_invalid_since_is_rejected(client, reader_headers):
    response = client.get(URL, params={"since": "not-a-date"}, headers=reader_headers)
    assert response.status_code == 422


def test_limit_beyond_the_cap_is_rejected(client, reader_headers):
    response = client.get(URL, params={"limit": 999}, headers=reader_headers)
    assert response.status_code == 422


def test_a_future_cursor_reports_no_changes(client, event_factory, reader_headers):
    event_factory(NOW)

    body = _get(
        client,
        params={"since": _iso(NOW + timedelta(hours=1))},
        headers=reader_headers,
    )

    assert body["events"] == []
    assert body["alerts_new"] == []
    assert body["alerts_status"] == []
    assert body["sessions"] == []
    assert body["blacklist"] == []
# ---------------------------------------------------------------------------
# Section deltas
# ---------------------------------------------------------------------------


def test_only_events_created_after_the_cursor_are_reported(
    client, event_factory, db, reader_headers
):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    old = event_factory(now - timedelta(hours=1))
    # Backdate created_at too: the factory leaves it at the insert-time
    # default (func.now()), which would sit inside the overlap window.
    old.created_at = now - timedelta(hours=1)
    db.commit()
    cursor = _get(client, headers=reader_headers)["server_time"]

    fresh = event_factory(now)
    fresh.created_at = now
    db.commit()

    body = _get(client, params={"since": cursor}, headers=reader_headers)

    assert [item["id"] for item in body["events"]] == [fresh.id]
    assert old.id not in [item["id"] for item in body["events"]]
    item = body["events"][0]
    assert item["result"] == "failure"
    assert item["source_ip"] == "10.0.0.1"


def test_new_alerts_and_status_changes_are_separate_sections(
    client, alert_factory, db, reader_headers
):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    cursor = _get(client, headers=reader_headers)["server_time"]

    created = alert_factory(title="Fresh detection")
    created.created_at = now
    db.commit()

    triaged = alert_factory(title="Older, just triaged")
    triaged.created_at = now - timedelta(hours=2)
    triaged.status = "acknowledged"
    triaged.status_updated_at = now
    triaged.status_updated_by = "admin"
    db.commit()

    body = _get(client, params={"since": cursor}, headers=reader_headers)

    assert [item["id"] for item in body["alerts_new"]] == [created.id]
    assert body["alerts_new"][0]["title"] == "Fresh detection"

    assert [item["id"] for item in body["alerts_status"]] == [triaged.id]
    status_item = body["alerts_status"][0]
    assert status_item["status"] == "acknowledged"
    assert status_item["status_updated_by"] == "admin"


def test_touched_sessions_and_blacklist_entries_are_reported_with_totals(
    client, session_factory, db, reader_headers
):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    session = session_factory(started_at=now - timedelta(hours=1))
    session.last_seen_at = now
    db.commit()

    entry = BlacklistedIP(
        list_type=IPListType.BLOCKLIST.value,
        entry_type="SINGLE",
        ip_address="203.0.113.9",
        description="blocked from a live-feed test",
        created_at=now,
        updated_at=now,
    )
    db.add(entry)
    db.commit()

    cursor = _get(client, headers=reader_headers)["server_time"]
    body = _get(client, params={"since": cursor}, headers=reader_headers)

    assert [item["id"] for item in body["sessions"]] == [session.id]
    assert body["sessions"][0]["status"] == "active"

    assert [item["id"] for item in body["blacklist"]] == [entry.id]
    assert body["blacklist"][0]["value"] == "203.0.113.9"
    assert body["blacklist"][0]["list_type"] == "BLOCKLIST"

    # Totals let the client notice deletions, which leave no timestamp trace.
    assert body["totals"]["blacklist_total"] == 1
    assert body["totals"]["blocklist_total"] == 1
    assert body["totals"]["whitelist_total"] == 0


# ---------------------------------------------------------------------------
# Overlap window and caps
# ---------------------------------------------------------------------------


def test_boundary_rows_inside_the_overlap_window_are_re_delivered(
    client, event_factory, db, reader_headers
):
    """Rows within CURSOR_OVERLAP_SECONDS behind the cursor come back again.

    Deliberate: a transaction that committed just before the previous
    response would otherwise be lost forever.  Clients deduplicate by id -
    the frontend liveConnection store does - so this never surfaces twice.
    """
    from app.services.live_service import CURSOR_OVERLAP_SECONDS

    event = event_factory(NOW)
    event.created_at = NOW
    db.commit()

    outside = _get(
        client,
        params={"since": _iso(NOW + timedelta(seconds=CURSOR_OVERLAP_SECONDS + 1))},
        headers=reader_headers,
    )
    assert outside["events"] == []

    inside = _get(
        client,
        params={"since": _iso(NOW - timedelta(seconds=CURSOR_OVERLAP_SECONDS - 1))},
        headers=reader_headers,
    )
    assert [item["id"] for item in inside["events"]] == [event.id]


def test_sections_are_capped_and_truncation_is_flagged(
    client, event_factory, db, reader_headers
):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    cursor = _get(client, headers=reader_headers)["server_time"]

    for offset in (2, 1):
        event = event_factory(now - timedelta(seconds=offset))
        event.created_at = now - timedelta(seconds=offset)
    db.commit()

    body = _get(client, params={"since": cursor, "limit": 1}, headers=reader_headers)

    assert len(body["events"]) == 1
    assert body["truncated"]["events"] is True
    # Newest first, so the most recent of the two (offset=1) is kept.
    assert body["events"][0]["created_at"].startswith(
        (now - timedelta(seconds=1)).isoformat()[:19]
    )

