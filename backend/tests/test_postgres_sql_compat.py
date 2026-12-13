"""SQL that SQLite accepts but PostgreSQL rejects.

The suite runs on SQLite, so these tests compile the statements for the
PostgreSQL dialect and check the parts that differ.
"""
from sqlalchemy.dialects import postgresql

from app.services.event_service import search_condition


def test_event_search_casts_the_inet_column_before_ilike():
    sql = str(search_condition("203.0.113.30").compile(dialect=postgresql.dialect()))
    assert "CAST(auth_events.source_ip AS VARCHAR) ILIKE" in sql
    assert "auth_events.source_ip ILIKE" not in sql


def test_event_search_still_matches_by_ip_and_username(client, event_factory, reader_headers):
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    event_factory(now, source_ip="203.0.113.30", username="deploy")
    event_factory(now, source_ip="198.51.100.2", username="root")

    def search(term):
        response = client.get(f"/api/v1/events/groups?search={term}", headers=reader_headers)
        assert response.status_code == 200
        return response.text

    assert "203.0.113.30" in search("203.0.113") and "198.51.100.2" not in search("203.0.113")
    assert "198.51.100.2" in search("ROOT")  # username match is case-insensitive
