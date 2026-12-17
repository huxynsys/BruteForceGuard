"""A system, domain or subdomain that is allowed to report events.

Each protected system owns one ingest token.  Only the SHA-256 hash of the
token is stored; the plaintext is shown once, when it is created or rotated.
The token is bound to the system: it may only submit events whose ``source``
equals the system ``name``.
"""
from datetime import datetime

from sqlalchemy import DateTime, Integer, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.database import Base


class ProtectedSystem(Base):
    __tablename__ = "protected_systems"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    #: Label sent as ``source`` in every event (1-50 characters, unique).
    name: Mapped[str] = mapped_column(String(50), nullable=False, unique=True)
    #: Domain, subdomain or hostname being protected (lower case, unique).
    domain: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    #: Default ``service`` for events that do not carry one (ssh, rdp, web, api...).
    service: Mapped[str] = mapped_column(String(100), nullable=False, default="web")
    #: SHA-256 of the ingest token (the plaintext is never stored).
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    #: First characters of the token, so an admin can tell tokens apart.
    token_prefix: Mapped[str] = mapped_column(String(16), nullable=False)
    created_by: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_event_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    event_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    @property
    def is_active(self) -> bool:
        return self.revoked_at is None
