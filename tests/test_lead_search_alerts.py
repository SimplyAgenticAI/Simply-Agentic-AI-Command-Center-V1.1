"""Lead web search keeps working when OpenAI is out of credits, and the owner hears about it.

Quota / credit / auth errors try a configured alternate provider before Bing/DuckDuckGo.
That fallback is recorded and the platform owner is alerted at most once per error type
per 24 hours. Scheduler job crashes use the same alert.
"""
import json

import pytest

import app as app_module


class _QuotaError(Exception):
    def __init__(self, code="credit_balance_exhausted", message=""):
        # A fake key-shaped token must never leave the process in an alert or /health.
        text = message or f"Error code: 429 - code={code} sk-proj-SUPERSECRETVALUE123456"
        super().__init__(text)
        self.code = code


class _Resp:
    def __init__(self, rows):
        self.output_text = json.dumps(rows)


class _OpenAI:
    def __init__(self, rows=None, fail=None):
        self.calls = []
        self._rows = rows or []
        self._fail = fail
        outer = self

        class _R:
            def create(self, **kw):
                outer.calls.append(kw)
                if outer._fail:
                    raise outer._fail
                return _Resp(outer._rows)

        self.responses = _R()


class _Block:
    def __init__(self, text):
        self.type = "text"
        self.text = text


class _ClaudeResp:
    def __init__(self, rows):
        self.content = [_Block(json.dumps(rows))]


class _Claude:
    def __init__(self, rows=None, fail=None):
        self.calls = []
        outer = self

        class _Messages:
            def create(self, **kw):
                outer.calls.append(kw)
                if fail:
                    raise fail
                return _ClaudeResp(rows or [])

        self.messages = _Messages()


_ROWS = [{
    "name": "Ann Ortiz",
    "company": "Ortiz HVAC",
    "website": "https://ortizhvac.com",
    "email": "ann@ortizhvac.com",
    "phone": "",
    "notes": "Austin HVAC",
}]


@pytest.fixture(autouse=True)
def _reset_alert_state(monkeypatch):
    monkeypatch.setattr(app_module, "_OPENAI_QUOTA_DEAD_UNTIL", 0.0)
    monkeypatch.setattr(app_module, "_OPENAI_BILLING_KIND", "openai_quota")
    path = app_module.DATA / "job_alert_state.json"
    if path.exists():
        path.unlink()
    yield
    if path.exists():
        path.unlink()


def _capture_alerts(monkeypatch):
    sent = []

    def _email(to, subject, body):
        sent.append({"to": to, "subject": subject, "body": body})
        return True

    notes = []
    monkeypatch.setattr(app_module, "_send_platform_email", _email)
    monkeypatch.setattr(app_module, "_platform_owner_email", lambda: "owner@example.com")
    monkeypatch.setattr(app_module, "_notif_push", lambda *a, **k: notes.append(a))
    monkeypatch.setattr(app_module, "_admin_usernames", lambda: ["owner"])
    monkeypatch.setattr(app_module, "_job_alert_now", lambda: 1_700_000_000.0)
    return sent, notes


def _pages(monkeypatch):
    monkeypatch.setattr(
        app_module, "_crm_fetch_contact_pages",
        lambda d, timeout=8: [("<p>Email ann@ortizhvac.com</p>", "https://ortizhvac.com")] if d == "ortizhvac.com" else [],
    )


def test_quota_error_uses_claude_web_search(monkeypatch):
    openai = _OpenAI(fail=_QuotaError())
    claude = _Claude(rows=_ROWS)
    sent, notes = _capture_alerts(monkeypatch)
    _pages(monkeypatch)
    monkeypatch.setattr(app_module, "get_openai_client", lambda: openai)
    monkeypatch.setattr(app_module, "_get_claude_client_for_user", lambda u=None: claude)

    out = app_module._crm_openai_web_search("hvac austin", "hvac", "Austin")

    assert [r["domain"] for r in out] == ["ortizhvac.com"]
    assert openai.calls and openai.calls[0]["tools"][0]["type"].startswith("web_search")
    assert claude.calls
    assert claude.calls[0]["tools"][0]["type"].startswith("web_search")
    assert claude.calls[0]["tools"][0]["name"] == "web_search"
    assert app_module._is_claude_model(claude.calls[0]["model"])
    assert sent and "lead_web_search" in sent[0]["subject"]
    assert "openai_quota" in sent[0]["subject"]
    assert "Anthropic Claude web search" in sent[0]["body"]
    assert "SUPERSECRET" not in sent[0]["body"]
    assert notes and notes[0][0] == "owner"
    # Still in the quota cooldown, the next query must not call OpenAI again,
    # and must keep using Claude. The owner is not emailed a second time.
    openai.calls.clear()
    again = app_module._crm_openai_web_search("hvac austin", "hvac", "Austin")
    assert again and openai.calls == []
    assert len(claude.calls) == 2
    assert len(sent) == 1


def test_quota_uses_saved_user_openai_key(monkeypatch):
    platform = _OpenAI(fail=_QuotaError("insufficient_quota"))
    owned = _OpenAI(rows=_ROWS)
    seen = {}

    def _client_for_key(key):
        seen["used"] = True
        assert key and key != (app_module.OPENAI_API_KEY or "")
        return owned

    _capture_alerts(monkeypatch)
    _pages(monkeypatch)
    monkeypatch.setattr(app_module, "get_openai_client", lambda: platform)
    monkeypatch.setattr(app_module, "_openai_client_for_key", _client_for_key)
    monkeypatch.setattr(app_module, "load_users", lambda: {"users": {
        "u1": {"username": "u1", "settings": {"openai_key": "sk-user-test"}},
    }})
    monkeypatch.setattr(app_module, "_get_claude_client_for_user", lambda u=None: (_ for _ in ()).throw(AssertionError("claude")))

    out = app_module._crm_openai_web_search("hvac austin", "hvac", "Austin", uname="u1")

    assert seen.get("used") is True
    assert owned.calls and [r["domain"] for r in out] == ["ortizhvac.com"]
    assert platform.calls  # platform key was tried first and failed


def test_quota_without_alternate_scrapes_and_alerts(monkeypatch):
    openai = _OpenAI(fail=_QuotaError())
    sent, _notes = _capture_alerts(monkeypatch)
    monkeypatch.setattr(app_module, "get_openai_client", lambda: openai)
    monkeypatch.setattr(app_module, "_get_claude_client_for_user", lambda u=None: None)
    monkeypatch.setattr(app_module, "ANTHROPIC_API_KEY", "")
    bing = [{"url": "https://ortizhvac.com", "title": "Ortiz HVAC", "domain": "ortizhvac.com", "snippet": "Austin"}]
    monkeypatch.setattr(app_module, "_crm_bing_search", lambda q, max_results=12: bing)
    monkeypatch.setattr(app_module, "_crm_ddg_search", lambda q, max_results=12: [])

    rows = app_module._crm_public_search("hvac austin", niche="hvac", location="Austin")

    assert any(r.get("domain") == "ortizhvac.com" for r in rows)
    assert sent
    body = sent[0]["body"]
    assert "lead_web_search" in body
    assert "openai_quota" in body
    assert "Bing/DuckDuckGo scraping" in body
    assert "Time:" in body
    assert "SUPERSECRET" not in body
    assert "low-credit" in body


def test_alert_rate_limit_is_one_per_error_type_per_day(monkeypatch):
    sent, _notes = _capture_alerts(monkeypatch)
    clock = {"t": 1_700_000_000.0}
    monkeypatch.setattr(app_module, "_job_alert_now", lambda: clock["t"])

    assert app_module._alert_job_failure("lead_web_search", "openai_quota", "insufficient_quota", fallback="Bing/DuckDuckGo scraping")
    assert app_module._alert_job_failure("lead_web_search", "openai_quota", "credit_balance_exhausted", fallback="Bing/DuckDuckGo scraping") is False
    assert len(sent) == 1

    assert app_module._alert_job_failure("daily_brief", "scheduler:daily_brief:RuntimeError", "boom")
    assert len(sent) == 2

    clock["t"] += 24 * 60 * 60 + 5
    assert app_module._alert_job_failure("lead_web_search", "openai_quota", "again", fallback="Bing/DuckDuckGo scraping")
    assert len(sent) == 3


def test_scheduler_job_failure_alerts(monkeypatch):
    sent, _notes = _capture_alerts(monkeypatch)
    monkeypatch.setattr(app_module, "_run_due_schedules_once", lambda: (_ for _ in ()).throw(RuntimeError("stacks down")))
    monkeypatch.setattr(app_module, "_daily_brief_tick", lambda: None)
    monkeypatch.setattr(app_module, "_sp_tick", lambda: None)
    monkeypatch.setattr(app_module, "_sched_broadcast_tick", lambda: None)
    monkeypatch.setattr(app_module, "_drip_tick", lambda uname: None)

    app_module._bg_schedule_once()

    assert sent
    body = sent[0]["body"]
    assert "action_stack_schedules" in body
    assert "RuntimeError" in body
    assert "stacks down" in body
    assert "Time:" in body
    last = app_module._last_job_failure()
    assert last["job"] == "action_stack_schedules"
    assert "RuntimeError" in last["error_type"]


def test_admin_health_shows_last_failure_without_secrets(flask_app, monkeypatch):
    _capture_alerts(monkeypatch)
    app_module._alert_job_failure(
        "lead_web_search", "openai_quota",
        "credit_balance_exhausted sk-proj-SUPERSECRETVALUE123456",
        fallback="Bing/DuckDuckGo scraping",
    )
    uname = "alerthealthadm"
    data = app_module.load_users()
    data.setdefault("users", {})[uname] = {
        "username": uname, "password_hash": "", "is_admin": True,
        "created_at": "2020-01-01T00:00:00Z",
    }
    app_module.save_users(data)
    app_module._invalidate_users_cache()
    try:
        anon = flask_app.test_client().get("/health")
        assert anon.get_json() == {"status": "ok", "version": app_module.APP_VERSION}
        c = flask_app.test_client()
        with c.session_transaction() as s:
            s["user"] = uname
        body = c.get("/health").get_json()
        fail = body["last_job_failure"]
        assert fail["job"] == "lead_web_search"
        assert fail["error_type"] == "openai_quota"
        assert fail["fallback"] == "Bing/DuckDuckGo scraping"
        assert fail["ts"]
        dumped = json.dumps(fail)
        assert "SUPERSECRET" not in dumped
        assert "sk-proj" not in dumped
        assert "credit_balance_exhausted" in dumped
    finally:
        data = app_module.load_users()
        (data.get("users") or {}).pop(uname, None)
        app_module.save_users(data)
        app_module._invalidate_users_cache()
