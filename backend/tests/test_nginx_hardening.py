"""Proxy rules that protect a hosted copy (checked on the config file itself)."""
import re
from pathlib import Path

CONF = (Path(__file__).resolve().parents[2] / "nginx" / "nginx.conf").read_text()


def test_login_is_rate_limited_at_the_proxy():
    assert re.search(r"limit_req_zone \$binary_remote_addr zone=bfg_login:\S+ rate=\d+r/m;", CONF)
    block = re.search(r"location = /api/v1/auth/login \{(.*?)\n    \}", CONF, re.S).group(1)
    assert "limit_req zone=bfg_login" in block and "limit_req_status 429" in block
    assert "proxy_pass http://bfg_api" in block


def test_forwarded_for_is_overwritten_never_appended():
    assert "proxy_add_x_forwarded_for" not in CONF
    assert CONF.count("X-Forwarded-For $remote_addr") >= 4


def test_every_proxied_route_forwards_the_real_client_address():
    for name in ("/health", "/health/ready", "/health/status", "/api/v1/auth/login", "/api/"):
        pattern = r"location (?:= )?" + re.escape(name) + r" \{(.*?)\n    \}"
        body = re.search(pattern, CONF, re.S).group(1)
        assert "X-Forwarded-For $remote_addr" in body, name
