"""Alembic head must match the SQLAlchemy models.

The suite builds tables with ``create_all``, so a model column that no
migration creates passes every other test and then fails in production
(this happened with ``blacklisted_ips.list_type``). These tests compare the
real migrated schema with the models and exercise the blocklist query on it.
"""
import pytest
import sqlalchemy as sa

import app.models  # noqa: F401
import app.models.alert  # noqa: F401
import app.models.attack_session  # noqa: F401
import app.models.audit_log  # noqa: F401
import app.models.auth_event  # noqa: F401
import app.models.system_config  # noqa: F401
import app.models.threat_indicator  # noqa: F401
import app.models.user  # noqa: F401
from app.db.database import Base

from tests.test_migrations import _column_names, _downgrade, _upgrade, migrated_db_url  # noqa: F401


def test_every_model_column_exists_after_migrating_to_head(migrated_db_url):
    _upgrade(migrated_db_url, "head")
    engine = sa.create_engine(migrated_db_url)
    inspector = sa.inspect(engine)
    migrated = set(inspector.get_table_names())
    problems = []
    for name, table in Base.metadata.tables.items():
        if name not in migrated:
            problems.append(f"table {name} has no migration")
            continue
        missing = {c.name for c in table.columns} - _column_names(engine, name)
        if missing:
            problems.append(f"{name} is missing {sorted(missing)}")
    assert not problems, "; ".join(problems)


def test_blocklist_query_works_on_the_migrated_schema(migrated_db_url):
    _upgrade(migrated_db_url, "head")
    engine = sa.create_engine(migrated_db_url)
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "INSERT INTO blacklisted_ips (entry_type, ip_address) "
                "VALUES ('SINGLE', '203.0.113.9')"
            )
        )
        row = conn.execute(
            sa.text("SELECT list_type FROM blacklisted_ips WHERE ip_address = '203.0.113.9'")
        ).one()
    assert row[0] == "BLOCKLIST"  # existing rows are backfilled as blocklist entries


def test_blacklist_migration_downgrades_and_reapplies(migrated_db_url):
    _upgrade(migrated_db_url, "head")
    _downgrade(migrated_db_url, "0009_live_change_indexes")
    engine = sa.create_engine(migrated_db_url)
    assert "list_type" not in _column_names(engine, "blacklisted_ips")
    _upgrade(migrated_db_url, "head")
    assert {"list_type", "added_by", "expires_at"} <= _column_names(engine, "blacklisted_ips")
