"""Webhook and email notification for new alerts.

Delivery is best effort and fully isolated from detection: it runs on a
background thread with a short timeout, and every failure is logged and
swallowed. A slow or broken webhook can never delay ingestion or lose an alert.
The URL may embed a secret (Slack/Discord tokens), so only the host is logged.
"""
from __future__ import annotations

import json
import logging
import re
import smtplib
from email.message import EmailMessage
from concurrent.futures import ThreadPoolExecutor
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlsplit

from app.core.config import settings

logger = logging.getLogger(__name__)

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
_CONTROL = re.compile(r"[\x00-\x1f\x7f]+")


def should_notify(alert: Any) -> bool:
    if not settings.alert_webhook_url:
        return False
    rank = SEVERITY_RANK.get(str(getattr(alert, "severity", "")).lower(), 0)
    return rank >= SEVERITY_RANK[settings.alert_webhook_min_severity]


def _clean(value: Any, limit: int = 120) -> str:
    """One-line text: usernames come from attackers and may hold newlines."""
    return _CONTROL.sub(" ", str(value if value is not None else "")).strip()[:limit]


def build_payload(alert: Any) -> dict[str, Any]:
    severity = _clean(alert.severity).upper()
    text = (
        f"[{severity}] {_clean(alert.title)}: {_clean(alert.source_ip)} "
        f"-> {_clean(alert.username) or 'n/a'} ({_clean(alert.service) or 'n/a'}), "
        f"alert #{alert.id}, risk {alert.risk_score if alert.risk_score is not None else 'n/a'}"
    )
    return {
        "text": text,  # Slack / Teams
        "content": text,  # Discord
        "alert": {
            "id": alert.id,
            "severity": _clean(alert.severity),
            "alert_type": _clean(alert.alert_type),
            "title": _clean(alert.title),
            "source_ip": _clean(alert.source_ip),
            "username": _clean(alert.username),
            "service": _clean(alert.service),
            "risk_score": alert.risk_score,
            "mitre_technique": _clean(alert.mitre_technique),
            "created_at": alert.created_at.isoformat() if alert.created_at else None,
        },
    }


def _post(url: str, payload: dict[str, Any], timeout: float) -> None:
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "User-Agent": "BruteForceGuard"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        response.read()


def _deliver(url: str, payload: dict[str, Any], timeout: float) -> None:
    host = urlsplit(url).hostname or "unknown"
    try:
        _post(url, payload, timeout)
        logger.info("Alert webhook delivered to %s (alert %s)", host, payload["alert"]["id"])
    except (urllib.error.URLError, OSError, ValueError) as exc:
        logger.warning("Alert webhook to %s failed: %s", host, type(exc).__name__)
    except Exception:  # noqa: BLE001 - nothing here may ever reach the ingest path
        logger.exception("Alert webhook to %s failed unexpectedly", host)


# Two workers at most: a burst of alerts queues up instead of spawning a thread each.
_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="alert-webhook")


def _submit(job) -> None:
    _executor.submit(job)


def email_enabled() -> bool:
    return bool(settings.smtp_host and settings.alert_email_from and settings.alert_email_recipients)


def should_email(alert: Any) -> bool:
    if not email_enabled():
        return False
    rank = SEVERITY_RANK.get(str(getattr(alert, "severity", "")).lower(), 0)
    return rank >= SEVERITY_RANK[settings.alert_email_min_severity]


def build_email(alert: Any) -> EmailMessage:
    """Plain-text message. Every attacker-controlled field is flattened to one
    line first, so it cannot inject headers or fake body lines."""
    payload = build_payload(alert)
    info = payload["alert"]
    message = EmailMessage()
    message["Subject"] = f"[BruteForceGuard] {payload['text']}"[:200]
    message["From"] = _clean(settings.alert_email_from, 254)
    message["To"] = ", ".join(_clean(a, 254) for a in settings.alert_email_recipients)
    lines = [f"{key}: {value}" for key, value in info.items()]
    message.set_content("New alert raised.\n\n" + "\n".join(lines) + "\n")
    return message


def _send_email(message: EmailMessage) -> None:
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=settings.smtp_timeout_seconds) as smtp:
        if settings.smtp_starttls:
            smtp.starttls()
        if settings.smtp_username:
            smtp.login(settings.smtp_username, settings.smtp_password)
        smtp.send_message(message)


def _deliver_email(message: EmailMessage, alert_id: Any) -> None:
    try:
        _send_email(message)
        logger.info("Alert email sent via %s (alert %s)", settings.smtp_host, alert_id)
    except (smtplib.SMTPException, OSError) as exc:
        logger.warning("Alert email via %s failed: %s", settings.smtp_host, type(exc).__name__)
    except Exception:  # noqa: BLE001 - nothing here may ever reach the ingest path
        logger.exception("Alert email via %s failed unexpectedly", settings.smtp_host)


def notify_alert(alert: Any) -> None:
    """Queue notifications for a newly created alert. Never raises."""
    try:
        if should_notify(alert):
            url = settings.alert_webhook_url
            payload = build_payload(alert)
            timeout = settings.alert_webhook_timeout_seconds
            _submit(lambda: _deliver(url, payload, timeout))
    except Exception:  # noqa: BLE001
        logger.exception("Could not queue alert webhook")
    try:
        if should_email(alert):
            message = build_email(alert)
            alert_id = alert.id
            _submit(lambda: _deliver_email(message, alert_id))
    except Exception:  # noqa: BLE001
        logger.exception("Could not queue alert email")
