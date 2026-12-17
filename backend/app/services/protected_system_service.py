"""Register, authenticate and revoke protected systems.

Authorization rules:
* only an admin may register, rotate or revoke (enforced in the router);
* the domain must sit under ``PROTECTED_DOMAIN_ALLOWLIST`` when that is set;
* a system token is accepted for events whose ``source`` equals the system name.
"""
import hashlib
import secrets
from datetime import datetime, timezone

from sqlalchemy import func, update
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.protected_system import ProtectedSystem

TOKEN_PREFIX = "bfg_"


class DomainNotAllowed(ValueError):
    pass


class DuplicateSystem(ValueError):
    pass


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _new_token() -> str:
    return TOKEN_PREFIX + secrets.token_urlsafe(32)


def domain_allowed(domain: str) -> bool:
    allowed = settings.protected_domain_allowlist_list
    if not allowed:
        return True
    return any(domain == base or domain.endswith("." + base) for base in allowed)


def create_system(
    db: Session, *, name: str, domain: str, service: str, created_by: str
) -> tuple[ProtectedSystem, str]:
    if not domain_allowed(domain):
        raise DomainNotAllowed(
            "This domain is not in the list of domains your organisation may protect"
        )
    clash = (
        db.query(ProtectedSystem)
        .filter((ProtectedSystem.name == name) | (ProtectedSystem.domain == domain))
        .first()
    )
    if clash is not None:
        raise DuplicateSystem("A system with this name or domain is already registered")
    token = _new_token()
    system = ProtectedSystem(
        name=name,
        domain=domain,
        service=service,
        token_hash=hash_token(token),
        token_prefix=token[:8],
        created_by=created_by,
    )
    db.add(system)
    db.commit()
    db.refresh(system)
    return system, token


def list_systems(db: Session) -> list[ProtectedSystem]:
    return db.query(ProtectedSystem).order_by(ProtectedSystem.created_at.desc()).all()


def get_system(db: Session, system_id: int) -> ProtectedSystem | None:
    return db.get(ProtectedSystem, system_id)


def rotate_token(db: Session, system: ProtectedSystem) -> str:
    """Issue a new token (the old one stops working) and re-activate the system."""
    token = _new_token()
    system.token_hash = hash_token(token)
    system.token_prefix = token[:8]
    system.revoked_at = None
    db.commit()
    return token


def revoke(db: Session, system: ProtectedSystem) -> None:
    if system.revoked_at is None:
        system.revoked_at = datetime.now(timezone.utc)
        db.commit()


def authenticate_token(db: Session, token: str) -> ProtectedSystem | None:
    """Return the active system that owns ``token`` (hash lookup)."""
    if not token.startswith(TOKEN_PREFIX):
        return None
    system = (
        db.query(ProtectedSystem)
        .filter(ProtectedSystem.token_hash == hash_token(token))
        .first()
    )
    if system is None or not system.is_active:
        return None
    return system


def has_systems(db: Session) -> bool:
    """True once any system was ever registered (revoked ones count).

    Revoking the last system must not re-open ingest to anonymous callers.
    """
    return (db.query(func.count(ProtectedSystem.id)).scalar() or 0) > 0


def record_event(db: Session, system_id: int) -> None:
    """Best-effort liveness update; never blocks ingestion."""
    try:
        db.execute(
            update(ProtectedSystem)
            .where(ProtectedSystem.id == system_id)
            .values(
                last_event_at=datetime.now(timezone.utc),
                event_count=ProtectedSystem.event_count + 1,
            )
        )
        db.commit()
    except Exception:  # pragma: no cover
        db.rollback()
