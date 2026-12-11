"""Login open-redirect, per-IP backoff, and login/signup accessibility."""
import re
from datetime import datetime, timedelta
from pathlib import Path

import pytest

import app as app_module

_PASS = "TestPass123!"


@pytest.fixture()
def clock(monkeypatch):
    state = {"t": datetime(2026, 12, 11, 15, 0, 0)}
    monkeypatch.setattr(app_module, "_utcnow", lambda: state["t"])
    return state


@pytest.fixture(autouse=True)
def _clear_attempts():
    app_module._LOGIN_ATTEMPTS.clear()
    yield
    app_module._LOGIN_ATTEMPTS.clear()


def _ensure_user(name):
    data = app_module.load_users()
    data.setdefault("users", {})[name] = app_module._new_user(name, _PASS)
    app_module.save_users(data)
    app_module._invalidate_users_cache()


def _drop_user(name):
    data = app_module.load_users()
    (data.get("users") or {}).pop(name, None)
    app_module.save_users(data)
    app_module._invalidate_users_cache()


def _login(client, name, password, next_url=None, ip=None, headers=None, field_next=False, cf=None):
    data = {"username": name, "password": password}
    if field_next and next_url is not None:
        data["next"] = next_url
    path = "/login"
    if next_url is not None and not field_next:
        path = "/login?next=" + next_url
    hdrs = dict(headers or {})
    if cf:
        hdrs["CF-Connecting-IP"] = cf
    kwargs = {}
    if ip:
        kwargs["environ_overrides"] = {"REMOTE_ADDR": ip}
    if hdrs:
        kwargs["headers"] = hdrs
    return client.post(path, data=data, **kwargs)


# ── A) open redirect ──────────────────────────────────────────────────────────

@pytest.mark.parametrize("bad", [
    r"/\evil.com",
    "//evil.com",
    "///evil.com",
    "https://evil.com",
    "http://evil.com/phish",
    "javascript:alert(1)",
    "/%5Cevil.com",
    "/%5cevil.com",
    "/%2F%2Fevil.com",
    "/%2f/evil.com",
    "/%252F%252Fevil.com",
    "/%255Cevil.com",
    r"/\\evil.com",
    "/%09/evil.com",
    "/\u2044evil.com",
    " /\\evil.com",
])
def test_safe_next_rejects_offsite(bad):
    assert app_module._safe_next_url(bad) == ""


@pytest.mark.parametrize("good", ["/", "/getting-started", "/extension/connect", "/foo/bar?x=1#y"])
def test_safe_next_allows_same_site_path(good):
    assert app_module._safe_next_url(good) == good


def test_login_bad_next_falls_back_to_dashboard(client):
    name = "redirectuser"
    _ensure_user(name)
    try:
        bad = client.post("/login?next=" + r"/\evil.com", data={"username": name, "password": _PASS})
        loc = bad.headers.get("Location") or ""
        assert bad.status_code in (302, 303)
        assert "evil.com" not in loc
        assert loc.endswith("/") or loc.endswith("/index")
        via_form = client.post("/login", data={"username": name, "password": _PASS, "next": "//evil.com"})
        assert "evil.com" not in (via_form.headers.get("Location") or "")
    finally:
        _drop_user(name)


def test_login_valid_next_is_followed(client):
    name = "redirectuser2"
    _ensure_user(name)
    try:
        ok = client.post("/login?next=/getting-started", data={"username": name, "password": _PASS})
        loc = ok.headers.get("Location") or ""
        assert ok.status_code in (302, 303)
        assert loc.endswith("/getting-started")
    finally:
        _drop_user(name)


# ── B) lockout / IP limit ─────────────────────────────────────────────────────

def test_client_ip_prefers_cloudflare_then_render_first_forwarded():
    """CF-Connecting-IP wins. Without it, the first X-Forwarded-For address is
    the visitor Render documents, not the last proxy address."""
    with app_module.app.test_request_context(
        "/login",
        headers={
            "X-Forwarded-For": "198.51.100.9, 203.0.113.50, 10.0.0.2",
            "CF-Connecting-IP": "203.0.113.50",
        },
        environ_base={"REMOTE_ADDR": "10.0.0.8"},
    ):
        assert app_module._get_client_ip() == "203.0.113.50"
    with app_module.app.test_request_context(
        "/login",
        headers={"X-Forwarded-For": "203.0.113.9, 10.0.0.2"},
        environ_base={"REMOTE_ADDR": "10.0.0.8"},
    ):
        assert app_module._get_client_ip() == "203.0.113.9"
    with app_module.app.test_request_context(
        "/login",
        environ_base={"REMOTE_ADDR": "198.51.100.10"},
    ):
        assert app_module._get_client_ip() == "198.51.100.10"


def test_account_backoff_is_short_and_does_not_lock_the_user(client, clock, monkeypatch):
    name = "backoffuser"
    _ensure_user(name)
    monkeypatch.setattr(app_module, "_LOGIN_IP_MAX", 100)  # this test is about the account, not the IP
    try:
        for _ in range(8):
            r = _login(client, name, "wrong-password", ip="203.0.113.8")
            assert r.status_code == 200
            assert "locked" not in r.get_data(as_text=True).lower()
            clock["t"] += timedelta(seconds=app_module._LOGIN_BACKOFF_CAP_S + 1)
        # Right password during the delay is not a 15-minute lockout.
        clock["t"] += timedelta(seconds=1)
        _login(client, name, "wrong-password", ip="203.0.113.9")
        held = _login(client, name, _PASS, ip="203.0.113.9")
        body = held.get_data(as_text=True)
        assert held.status_code == 200
        assert "Wait" in body and "seconds" in body
        assert "minute" not in body.lower()
        clock["t"] += timedelta(seconds=app_module._LOGIN_BACKOFF_CAP_S + 1)
        ok = _login(client, name, _PASS, ip="203.0.113.9")
        assert ok.status_code in (302, 303)
    finally:
        _drop_user(name)


def test_per_ip_limit_does_not_follow_a_spoofed_forwarded_for(client, clock, monkeypatch):
    name = "ipuser"
    other = "ipother"
    _ensure_user(name)
    _ensure_user(other)
    monkeypatch.setattr(app_module, "_LOGIN_IP_MAX", 3)
    try:
        # Same socket (the Render proxy) for everyone. The visitor is CF-Connecting-IP.
        proxy = "10.0.0.1"
        for _ in range(3):
            _login(client, name, "wrong-password", ip=proxy, cf="203.0.113.20",
                   headers={"X-Forwarded-For": "203.0.113.20, 10.0.0.2"})
        blocked = _login(client, name, _PASS, ip=proxy, cf="203.0.113.20",
                         headers={"X-Forwarded-For": "198.51.100.77, 10.0.0.2"})
        text = blocked.get_data(as_text=True)
        assert blocked.status_code == 200
        assert "this network" in text
        # A different visitor on the same proxy is not paused. Wait out the account delay first.
        clock["t"] += timedelta(seconds=app_module._LOGIN_BACKOFF_CAP_S + 1)
        ok = _login(client, name, _PASS, ip=proxy, cf="203.0.113.21")
        assert ok.status_code in (302, 303)
        fresh = _login(client, other, "wrong-password", ip=proxy, cf="198.51.100.77")
        assert "this network" not in fresh.get_data(as_text=True)
    finally:
        _drop_user(name)
        _drop_user(other)


# ── C) accessibility ──────────────────────────────────────────────────────────

def test_login_and_register_have_lang_heading_and_labels(client, monkeypatch):
    monkeypatch.setattr(app_module, "_signup_enabled", lambda: True)
    pages = {
        "/login": "login-username",
        "/register": "register-username",
    }
    for path, field_id in pages.items():
        html = client.get(path).get_data(as_text=True)
        assert re.search(r"<html\b[^>]*\blang=['\"]en['\"]", html, re.I), path
        assert re.search(r"<h1\b", html, re.I), path
        assert f'for="{field_id}"' in html
        assert f'id="{field_id}"' in html
        assert "click here" not in html.lower()


def test_page_templates_set_lang_en():
    root = Path("templates/index.html").read_text(encoding="utf-8").splitlines()[1]
    assert re.search(r"\blang=['\"]en['\"]", root)
    src = Path("app.py").read_text(encoding="utf-8")
    tags = re.findall(r"<html\b[^>\n]*>", src, flags=re.I)
    assert tags, "expected page templates"
    for tag in tags:
        assert re.search(r"""\blang\s*=\s*(['"]en['"]|en\b)""", tag, re.I), tag
    assert "click here" not in src.lower()
