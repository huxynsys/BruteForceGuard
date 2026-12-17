"""Protected systems: per-system ingest tokens.

Revision ID: 0011_protected_systems
Revises: 0010_blacklist_list_type
Create Date: 2026-12-18
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0011_protected_systems"
down_revision: Union[str, None] = "0010_blacklist_list_type"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    if sa.inspect(op.get_bind()).has_table("protected_systems"):
        return
    op.create_table(
        "protected_systems",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("name", sa.String(50), nullable=False, unique=True),
        sa.Column("domain", sa.String(255), nullable=False, unique=True),
        sa.Column("service", sa.String(100), nullable=False, server_default="web"),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("token_prefix", sa.String(16), nullable=False),
        sa.Column("created_by", sa.String(255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_event_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("event_count", sa.Integer(), nullable=False, server_default="0"),
    )
    op.create_index("ix_protected_systems_token_hash", "protected_systems", ["token_hash"], unique=True)


def downgrade() -> None:
    op.drop_index("ix_protected_systems_token_hash", table_name="protected_systems")
    op.drop_table("protected_systems")
