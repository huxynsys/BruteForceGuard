"""Blocklist feed and IP check for the systems BruteForceGuard protects.

* ``GET /api/v1/feed/blocklist?format=text|json|nginx`` lists blocked
  addresses and ranges (as CIDR) so a firewall, WAF or reverse proxy can
  enforce them.
* ``GET /api/v1/feed/check?ip=`` answers ``200`` (allowed) or ``403``
  (blocked); it fits nginx ``auth_request``.

Allowed callers: an active protected-system token, or a signed-in user.
"""
from datetime import datetime, timezone
from ipaddress import ip_address, summarize_address_range

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Response
from sqlalchemy.orm import Session

from app.api.deps import bearer_token, resolve_principal
from app.crud import blacklist as crud_blacklist
from app.db.database import get_db
from app.models import BlacklistedIP, BlacklistEntryType, IPListType
from app.services import protected_system_service

router = APIRouter(prefix="/api/v1/feed", tags=["feed"])


def require_feed_access(
    authorization: str | None = Header(default=None, alias="Authorization"),
    x_user_id: str | None = Header(default=None, alias="X-User-Id"),
    db: Session = Depends(get_db),
) -> None:
    token = bearer_token(authorization)
    if token is not None:
        if protected_system_service.authenticate_token(db, token) is not None:
            return
        if resolve_principal(db, token, x_user_id) is not None:
            return
    raise HTTPException(
        status_code=401,
        detail="Authentication required",
        headers={"WWW-Authenticate": "Bearer"},
    )


def _is_live(entry: BlacklistedIP, now: datetime) -> bool:
    if entry.expires_at is None:
        return True
    expires = entry.expires_at
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    return expires > now


def blocked_networks(db: Session) -> list[str]:
    """Active blocklist entries as sorted, de-duplicated CIDR strings."""
    now = datetime.now(timezone.utc)
    rows = (
        db.query(BlacklistedIP)
        .filter(BlacklistedIP.list_type == IPListType.BLOCKLIST.value)
        .all()
    )
    result: set[str] = set()
    for row in rows:
        if not _is_live(row, now):
            continue
        try:
            if row.entry_type == BlacklistEntryType.SINGLE and row.ip_address:
                addr = ip_address(str(row.ip_address).split("/")[0])
                result.add(f"{addr}/{addr.max_prefixlen}")
            elif (
                row.entry_type == BlacklistEntryType.RANGE
                and row.ip_range_start
                and row.ip_range_end
            ):
                first = ip_address(str(row.ip_range_start).split("/")[0])
                last = ip_address(str(row.ip_range_end).split("/")[0])
                result.update(str(n) for n in summarize_address_range(first, last))
        except ValueError:
            continue  # REGION entries and malformed rows have no CIDR form
    return sorted(result)


@router.get("/blocklist")
def blocklist_feed(
    format: str = Query("text", pattern="^(text|json|nginx)$"),
    db: Session = Depends(get_db),
    _: None = Depends(require_feed_access),
):
    networks = blocked_networks(db)
    if format == "json":
        return {"generated_at": datetime.now(timezone.utc).isoformat(), "networks": networks}
    if format == "nginx":
        body = "".join(f"deny {n};\n" for n in networks)
    else:
        body = "".join(f"{n}\n" for n in networks)
    return Response(content=body, media_type="text/plain")


@router.get("/check")
def check_ip(
    ip: str = Query(..., max_length=64),
    db: Session = Depends(get_db),
    _: None = Depends(require_feed_access),
):
    try:
        address = ip_address(ip.strip())
    except ValueError:
        raise HTTPException(status_code=422, detail="ip must be a valid IPv4 or IPv6 address")
    if crud_blacklist.is_ip_blacklisted(db, address):
        raise HTTPException(status_code=403, detail="blocked")
    return {"ip": str(address), "blocked": False}
