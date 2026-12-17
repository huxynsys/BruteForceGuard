"""Report login attempts from your own application to BruteForceGuard.

Standard library only; copy this one file into your project.

    from bfg_client import BFGClient, client_ip

    bfg = BFGClient()   # reads BFG_URL, BFG_TOKEN, BFG_SOURCE from the environment
    ip = client_ip(request.remote_addr, request.headers, trusted_proxies={"10.0.0.5"})
    bfg.report(source_ip=ip, username=form_user, success=False)

``report`` never raises and never blocks your login for long (short timeout),
so an outage of BruteForceGuard cannot lock your users out.
"""
from __future__ import annotations

import json
import logging
import os
import urllib.request
from datetime import datetime, timezone
from ipaddress import ip_address
from typing import Mapping

log = logging.getLogger("bfg_client")


def client_ip(
    remote_addr: str,
    headers: Mapping[str, str],
    trusted_proxies: set[str] | frozenset[str] = frozenset(),
) -> str:
    """The real client address.

    ``X-Forwarded-For`` / ``CF-Connecting-IP`` are used only when the direct
    peer (``remote_addr``) is one of ``trusted_proxies``; otherwise anyone
    could forge them.  For ``X-Forwarded-For`` the right-most address that is
    not itself a trusted proxy is taken.
    """
    if remote_addr not in trusted_proxies:
        return remote_addr
    lowered = {k.lower(): v for k, v in headers.items()}
    cf = lowered.get("cf-connecting-ip")
    if cf and _valid(cf.strip()):
        return cf.strip()
    forwarded = lowered.get("x-forwarded-for", "")
    for part in reversed([p.strip() for p in forwarded.split(",") if p.strip()]):
        if part in trusted_proxies:
            continue
        if _valid(part):
            return part
    return remote_addr


def _valid(value: str) -> bool:
    try:
        ip_address(value)
        return True
    except ValueError:
        return False


class BFGClient:
    def __init__(
        self,
        url: str | None = None,
        token: str | None = None,
        source: str | None = None,
        service: str | None = None,
        timeout: float = 3.0,
    ) -> None:
        self.url = (url or os.environ.get("BFG_URL", "")).rstrip("/")
        self.token = token or os.environ.get("BFG_TOKEN", "")
        self.source = source or os.environ.get("BFG_SOURCE", "")
        self.service = service or os.environ.get("BFG_SERVICE")
        self.timeout = timeout

    def report(
        self,
        *,
        source_ip: str,
        success: bool,
        username: str | None = None,
        service: str | None = None,
        user_agent: str | None = None,
        timestamp: datetime | None = None,
    ) -> bool:
        """Send one login attempt. Returns True when BruteForceGuard accepted it."""
        if not (self.url and self.token and self.source):
            log.warning("BFG_URL, BFG_TOKEN and BFG_SOURCE must be set; event not sent")
            return False
        body = {
            "timestamp": (timestamp or datetime.now(timezone.utc)).isoformat(),
            "source": self.source,
            "source_ip": source_ip,
            "username": username,
            "result": "success" if success else "failure",
            "service": service or self.service,
            "user_agent": user_agent,
        }
        request = urllib.request.Request(
            self.url + "/api/v1/events/",
            data=json.dumps({k: v for k, v in body.items() if v is not None}).encode(),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.token}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return 200 <= response.status < 300
        except Exception as exc:  # never break the caller's login flow
            log.warning("could not report event to BruteForceGuard: %s", exc)
            return False
