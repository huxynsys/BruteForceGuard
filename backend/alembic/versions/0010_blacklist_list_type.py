"""Blocklist/whitelist columns on blacklisted_ips.

Revision ID: 0010_blacklist_list_type
Revises: 0009_live_change_indexes
Create Date: 2026-12-07

The model gained ``list_type`` (BLOCKLIST/WHITELIST), ``added_by`` and
``expires_at`` after migration 0003, but no migration added them. Databases
built by Alembic therefore failed on every request (the IP-block middleware
queries ``list_type``). Databases created earlier by ``create_all`` already
have the columns, so each step is skipped when the column exists.
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0010_blacklist_list_type"
down_revision: Union[str, None] = "0009_live_change_indexes"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TABLE = "blacklisted_ips"
INDEX = "ix_blacklisted_ips_list_type"


def _columns() -> set[str]:
    return {c["name"] for c in sa.inspect(op.get_bind()).get_columns(TABLE)}


def _indexes() -> set[str]:
    return {i["name"] for i in sa.inspect(op.get_bind()).get_indexes(TABLE)}


def upgrade() -> None:
    existing = _columns()
    with op.batch_alter_table(TABLE) as batch:
        if "list_type" not in existing:
            # server_default backfills existing rows as blocklist entries,
            # which is what every row meant before whitelists existed.
            batch.add_column(
                sa.Column(
                    "list_type",
                    sa.String(length=20),
                    nullable=False,
                    server_default="BLOCKLIST",
                )
            )
        if "added_by" not in existing:
            batch.add_column(sa.Column("added_by", sa.String(length=255), nullable=True))
        if "expires_at" not in existing:
            batch.add_column(sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True))
    if INDEX not in _indexes():
        op.create_index(INDEX, TABLE, ["list_type"])


def downgrade() -> None:
    if INDEX in _indexes():
        op.drop_index(INDEX, table_name=TABLE)
    existing = _columns()
    with op.batch_alter_table(TABLE) as batch:
        for name in ("expires_at", "added_by", "list_type"):
            if name in existing:
                batch.drop_column(name)
