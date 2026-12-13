"""Email notifications: right alerts, safe headers, never harms ingestion."""
import logging
import smtplib

import pytest
from pydantic import ValidationError

from app.core.config import Settings, settings
from app.services import notification_service as ns
from tests.test_alert_webhook import _Alert


@pytest.fixture()
def mail(monkeypatch):
    """Email on, delivery run inline and captured instead of sent."""
    sent = []
    monkeypatch.setattr(settings, "smtp_host", "smtp.example.com", raising=False)
    monkeypatch.setattr(settings, "alert_email_from", "bfg@example.com", raising=False)
    monkeypatch.setattr(settings, "alert_email_to", "a@example.com, b@example.com", raising=False)
    monkeypatch.setattr(settings, "alert_email_min_severity", "critical", raising=False)
    monkeypatch.setattr(ns, "_submit", lambda job: job())
    monkeypatch.setattr(ns, "_send_email", lambda message: sent.append(message))
    return sent


def test_off_by_default(monkeypatch):
    sent = []
    monkeypatch.setattr(ns, "_submit", lambda job: job())
    monkeypatch.setattr(ns, "_send_email", lambda message: sent.append(message))
    ns.notify_alert(_Alert())
    assert sent == []


def test_needs_host_sender_and_recipient(mail, monkeypatch):
    monkeypatch.setattr(settings, "alert_email_to", "", raising=False)
    ns.notify_alert(_Alert())
    assert mail == []


def test_sends_to_every_recipient(mail):
    ns.notify_alert(_Alert())
    assert len(mail) == 1
    message = mail[0]
    assert message["To"] == "a@example.com, b@example.com"
    assert message["From"] == "bfg@example.com"
    assert "CRITICAL" in message["Subject"]
    assert "203.0.113.30" in message.get_content()


def test_below_minimum_severity_is_not_sent(mail):
    alert = _Alert()
    alert.severity = "high"
    ns.notify_alert(alert)
    assert mail == []


def test_attacker_text_cannot_inject_headers(mail):
    alert = _Alert()
    alert.username = "root\r\nBcc: attacker@evil.test"
    ns.notify_alert(alert)
    message = mail[0]
    assert message["Bcc"] is None
    assert "\n" not in message["Subject"] and "\r" not in message["Subject"]


def test_smtp_failure_is_swallowed_and_logged(mail, monkeypatch, caplog):
    def boom(message):
        raise smtplib.SMTPConnectError(421, "down")

    monkeypatch.setattr(ns, "_send_email", boom)
    with caplog.at_level(logging.WARNING):
        ns.notify_alert(_Alert())  # must not raise
    assert "failed" in caplog.text


def test_password_is_never_logged(mail, monkeypatch, caplog):
    monkeypatch.setattr(settings, "smtp_password", "s3cret-pass", raising=False)

    def boom(message):
        raise smtplib.SMTPAuthenticationError(535, "bad")

    monkeypatch.setattr(ns, "_send_email", boom)
    with caplog.at_level(logging.DEBUG):
        ns.notify_alert(_Alert())
    assert "s3cret-pass" not in caplog.text


def test_invalid_min_severity_is_rejected():
    with pytest.raises(ValidationError):
        Settings(alert_email_min_severity="urgent")


def test_smtp_session_uses_starttls_and_login(monkeypatch):
    calls = []

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            calls.append(("connect", host, port, timeout))

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def starttls(self):
            calls.append(("starttls",))

        def login(self, user, password):
            calls.append(("login", user))

        def send_message(self, message):
            calls.append(("send", message["To"]))

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    monkeypatch.setattr(settings, "smtp_username", "user", raising=False)
    monkeypatch.setattr(settings, "smtp_host", "smtp.example.com", raising=False)
    monkeypatch.setattr(settings, "alert_email_from", "bfg@example.com", raising=False)
    monkeypatch.setattr(settings, "alert_email_to", "a@example.com", raising=False)
    ns._send_email(ns.build_email(_Alert()))
    assert [c[0] for c in calls] == ["connect", "starttls", "login", "send"]
