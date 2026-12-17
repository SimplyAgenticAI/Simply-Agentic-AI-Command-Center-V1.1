"""Light checks for the round table hub. No provider network calls."""

import json
from pathlib import Path

import pytest

from roundtable.builtins import BUILTIN_ORDER, catalog
from roundtable.orchestrator import run_round
from roundtable.providers import REGISTRY
from roundtable.providers.base import (
    ProviderCapabilities,
    ProviderMessage,
    ProviderRequest,
    ProviderStatus,
    ProviderUnavailable,
    StreamEvent,
    ai_generated_label,
)
from roundtable.service import add_builtin, add_custom
from roundtable.state import FRAME_BEATS, IllegalTransition, RoundTableState, StateMachine, preview_round
from roundtable.store import load


SPEC = Path(__file__).resolve().parents[1] / "docs" / "ROUND_TABLE_SPEC.md"


class _Registry:
    def __init__(self, plugin):
        self.plugin = plugin

    def get(self, provider_id):
        if provider_id == self.plugin.id:
            return self.plugin
        return None


def test_five_providers_register_two_live_three_coming_soon():
    described = REGISTRY.describe_all()
    assert [item["id"] for item in described] == ["chatgpt", "claude", "grok", "dots", "metamuse"]
    by_id = {item["id"]: item for item in described}
    assert by_id["chatgpt"]["registration"] == "live"
    assert by_id["claude"]["registration"] == "live"
    assert by_id["chatgpt"]["capabilities"] == {"streaming": True, "tools": True}
    assert by_id["claude"]["capabilities"] == {"streaming": True, "tools": True}
    for stub in ("grok", "dots", "metamuse"):
        assert by_id[stub]["registration"] == "coming_soon"
        assert by_id[stub]["status"] == "coming_soon"
        assert by_id[stub]["disclosure_label"].startswith("AI-generated · ")
    assert by_id["chatgpt"]["disclosure_label"] == "AI-generated · ChatGPT"
    assert by_id["claude"]["disclosure_label"] == "AI-generated · Claude"


def test_live_plugins_refuse_without_a_key(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    request = ProviderRequest(system="You are a test.", messages=[ProviderMessage(role="user", content="Hi")])
    for provider_id in ("chatgpt", "claude"):
        plugin = REGISTRY.get(provider_id)
        assert plugin.status() == ProviderStatus.UNCONFIGURED
        with pytest.raises(ProviderUnavailable):
            plugin.send(request)
        with pytest.raises(ProviderUnavailable):
            plugin.stream(request)


def test_stubs_do_not_call_out():
    request = ProviderRequest(system="", messages=[])
    for provider_id in ("grok", "dots", "metamuse"):
        plugin = REGISTRY.get(provider_id)
        assert plugin.status(api_key="present-on-purpose") == ProviderStatus.COMING_SOON
        with pytest.raises(ProviderUnavailable) as raised:
            plugin.send(request)
        assert "No request was sent" in str(raised.value)
        with pytest.raises(ProviderUnavailable):
            plugin.stream(request)


def test_state_machine_walks_the_round_and_rejects_a_skip():
    machine = StateMachine()
    for state in ("turn_assigned", "thinking", "speaking", "tool_use", "thinking", "speaking", "handoff", "turn_assigned", "thinking", "speaking", "done", "idle"):
        machine.transition(state)
    assert machine.state == RoundTableState.IDLE
    with pytest.raises(IllegalTransition):
        machine.transition("speaking")


def test_preview_covers_every_frame_without_a_provider():
    seats = [{"id": "s1", "name": "Alex"}, {"id": "s2", "name": "Willow"}]
    events = preview_round(seats)
    states = [event["state"] for event in events]
    assert states[0] == "turn_assigned"
    for name in FRAME_BEATS:
        assert name in states
    assert all(event["preview"] is True for event in events)
    speaking = [event for event in events if event["state"] == "speaking"]
    assert speaking[0]["sample_text"] == "Motion preview. No provider was called."
    assert "provider_label" not in speaking[0]


def test_new_table_is_empty_and_builtins_are_opt_in(monkeypatch, tmp_path):
    monkeypatch.setenv("ROUND_TABLE_DATA_DIR", str(tmp_path))
    doc = load("ada")
    assert doc["tables"][0]["seat_ids"] == []
    assert [item["key"] for item in catalog()] == BUILTIN_ORDER
    seat = add_builtin("ada", "Alex", "chatgpt")
    assert seat["name"] == "Alex"
    assert seat["builtin_key"] == "Alex"
    stored = load("ada")
    assert [item["name"] for item in stored["seats"]] == ["Alex"]
    custom = add_custom("ada", {
        "name": "Jordan",
        "role": "Research partner",
        "instructions": "Ask one careful question before you answer.",
        "provider_id": "claude",
        "color": "#0e7490",
        "avatar": "J",
    })
    assert custom["builtin_key"] == ""
    assert [item["name"] for item in load("ada")["seats"]] == ["Alex", "Jordan"]


def test_live_round_labels_output_and_stubs_stay_quiet(monkeypatch, tmp_path):
    monkeypatch.setenv("ROUND_TABLE_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    class Live:
        id = "chatgpt"
        display_name = "ChatGPT"
        disclosure_name = "ChatGPT"

        def capabilities(self):
            return ProviderCapabilities(streaming=True, tools=True)

        def status(self, api_key="", last_error=""):
            return ProviderStatus.LIVE

        def stream(self, request):
            if any(message.role == "tool" for message in request.messages):
                yield StreamEvent(kind="text", text="Noted.")
                yield StreamEvent(kind="done")
                return
            yield StreamEvent(kind="text", text="Hello from the table.")
            yield StreamEvent(
                kind="tool_call",
                tool_name="remember_for_table",
                tool_args={"note": "The launch date is Friday."},
                tool_call_id="call_1",
            )
            yield StreamEvent(kind="done")

    add_builtin("ada", "Willow", "chatgpt")
    events = list(run_round("ada", "What should we remember?", registry=_Registry(Live())))
    states = [event["state"] for event in events if event.get("type") == "state"]
    assert states == [
        "turn_assigned", "thinking", "speaking", "tool_use", "thinking", "speaking", "done", "idle",
    ]
    messages = [event["message"] for event in events if event.get("type") == "message"]
    assert len(messages) == 1
    assert messages[0]["ai_generated"] is True
    assert messages[0]["disclosure_label"] == ai_generated_label("ChatGPT")
    assert load("ada")["notes"][0]["note"] == "The launch date is Friday."

    class Quiet:
        id = "grok"
        display_name = "Grok"
        disclosure_name = "Grok"
        called = False

        def capabilities(self):
            return ProviderCapabilities(streaming=False, tools=False)

        def status(self, api_key="", last_error=""):
            return ProviderStatus.COMING_SOON

        def stream(self, request):
            Quiet.called = True
            raise AssertionError("coming soon provider was called")

    add_builtin("ada", "Orion", "grok")
    events = list(run_round("ada", "Orion, take this.", seat_id=_seat_id("ada", "Orion"), registry=_Registry(Quiet())))
    assert Quiet.called is False
    notices = [event["text"] for event in events if event.get("type") == "notice"]
    assert any("coming soon" in text and "No request was sent" in text for text in notices)
    assert not any(event.get("type") == "message" for event in events)


def _seat_id(username, name):
    for seat in load(username)["seats"]:
        if seat["name"] == name:
            return seat["id"]
    raise AssertionError(name)


def test_spec_matches_the_frame_contract():
    text = SPEC.read_text(encoding="utf-8")
    for name in ("User", "Workspace", "Table", "Seat", "Provider", "Conversation", "Message", "Turn"):
        assert name in text
    for state, frame in FRAME_BEATS.items():
        assert state in text
        assert frame["caption"] in text
    for label in ("AI-generated · ChatGPT", "AI-generated · Claude", "Coming soon"):
        assert label in text
    page = (SPEC.parent.parent / "templates" / "round_table.html").read_text(encoding="utf-8")
    assert "Who sits at your table?" in page
    assert "AI-generated · " in page
    assert "\u2014" not in page
    assert "\u2014" not in text


def test_round_table_page_and_turn_stream(auth_client):
    # auth_client registers but does not always log in on later tests. Log in explicitly.
    auth_client.post("/login", data={"username": "smoketest", "password": "TestPass123!"}, follow_redirects=True)
    page = auth_client.get("/round-table")
    assert page.status_code == 200
    body = page.get_data(as_text=True)
    assert "Who sits at your table?" in body
    assert "Coming soon" in body
    boot = json.loads(body.split('id="rt-boot" type="application/json">', 1)[1].split("</script>", 1)[0])
    assert boot["seats"] == []
    assert [item["key"] for item in boot["builtins"]] == BUILTIN_ORDER
    assert [item["id"] for item in boot["providers"]] == ["chatgpt", "claude", "grok", "dots", "metamuse"]

    token = auth_client.get("/api/csrf_token").get_json()["csrf_token"]
    headers = {"X-CSRF-Token": token}
    seated = auth_client.post(
        "/api/round-table/seats",
        json={"builtin": "Luna", "provider_id": "grok"},
        headers=headers,
    )
    assert seated.status_code == 200
    assert seated.get_json()["seat"]["name"] == "Luna"
    again = auth_client.get("/api/round-table/bootstrap")
    assert [seat["name"] for seat in again.get_json()["seats"]] == ["Luna"]

    preview = auth_client.post("/api/round-table/preview", json={}, headers=headers)
    assert preview.status_code == 200
    states = [event["state"] for event in preview.get_json()["events"]]
    assert "speaking" in states and "tool_use" in states and "done" in states

    stream = auth_client.post(
        "/api/round-table/turns",
        json={"prompt": "Say hello.", "seat_id": ""},
        headers=headers,
    )
    assert stream.status_code == 200
    raw = stream.get_data(as_text=True)
    assert "coming soon" in raw
    assert "No request was sent" in raw
    assert "AI-generated" not in raw


def test_anonymous_round_table_does_not_crash(client):
    page = client.get("/round-table")
    assert page.status_code < 500
    api = client.get("/api/round-table/bootstrap")
    assert api.status_code < 500
