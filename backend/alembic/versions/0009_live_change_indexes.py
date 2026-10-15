"""Live change-feed indexes.

Revision ID: 0009_live_change_indexes
Revises: 0008_system_config
Create Date: 2026-10-13

Adds the three indexes the live change feed (`GET /api/v1/live/updates`)
range-scans on every poll:

* ``auth_events.created_at``       - new-event deltas
* ``alerts.status_updated_at``     - triage-transition deltas (nullable
  column; plain B-tree, NULLs are simply never matched)
* ``blacklisted_ips.updated_at``   - IP-list edit deltas

``alerts.created_at`` and ``attack_sessions.last_seen_at`` are already
indexed by their originating migrations.  Without these indexes every poll
degenerates into a sequential scan over the widest tables in the product,
so they are part of the near-real-time feature, not an optimization.
"""

from typing import Sequence, Union

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0009_live_change_indexes"
down_revision: Union[str, None] = "0008_system_config"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_index(
        "ix_auth_events_created_at", "auth_events", ["created_at"]
    )
    op.create_index(
        "ix_alerts_status_updated_at", "alerts", ["status_updated_at"]
    )
    op.create_index(
        "ix_blacklisted_ips_updated_at", "blacklisted_ips", ["updated_at"]
    )


def downgrade() -> None:
    op.drop_index("ix_blacklisted_ips_updated_at", table_name="blacklisted_ips")
    op.drop_index("ix_alerts_status_updated_at", table_name="alerts")
    op.drop_index("ix_auth_events_created_at", table_name="auth_events")
