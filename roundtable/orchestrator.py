"""Run one round: assign turns, stream live providers, skip stubs.

The state machine is the only way a round moves. A provider that is not
`live` never has `stream` called.
"""

from __future__ import annotations

from typing import Iterator

from roundtable.ids import new_id, now_iso
from roundtable.providers import REGISTRY, ProviderRegistry
from roundtable.providers.base import (
    ProviderMessage,
    ProviderPlugin,
    ProviderRequest,
    ProviderStatus,
    ProviderUnavailable,
    REMEMBER_TOOL,
    ToolCall,
    ai_generated_label,
)
from roundtable.service import conversation_messages, ordered_seats
from roundtable.state import ALLOWED, RoundTableState, StateMachine
from roundtable.store import HubError, load, update

_TOOL_LABELS = {"remember_for_table": "Remember for the table"}
_MAX_TOOL_ROUNDS = 2


def _system_prompt(seat: dict, seats: list[dict], notes: list[dict], conversation_id: str) -> str:
    others = [
        f"{other['name']} ({other['role']})"
        for other in seats
        if other["id"] != seat["id"]
    ]
    lines = [
        f"You are {seat['name']}, {seat['role']}. You are an AI teammate at a round table. You are not a human.",
        "Never claim to be a person, and never claim your words were written by a human.",
        "The product shows your reply with an AI-generated label that names your provider.",
        "Stay inside your role. Do not send bulk marketing messages.",
        "",
        seat.get("instructions") or "",
    ]
    if others:
        lines.append("")
        lines.append("Others seated now: " + ", ".join(others) + ".")
        lines.append("Do not speak as them.")
    remembered = [
        note.get("note")
        for note in notes
        if note.get("conversation_id") == conversation_id and note.get("note")
    ][-8:]
    if remembered:
        lines.append("")
        lines.append("Notes the table is remembering:")
        lines.extend(f"- {note}" for note in remembered)
    return "\n".join(lines).strip()


def _history(messages: list[dict]) -> list[ProviderMessage]:
    history: list[ProviderMessage] = []
    for message in messages:
        role = message.get("role")
        if role == "user":
            history.append(ProviderMessage(role="user", content=message.get("content") or ""))
        elif role == "assistant" and (message.get("content") or "").strip():
            history.append(ProviderMessage(role="assistant", content=message["content"]))
    return history[-20:]


def _run_tool(note_text: str, username: str, conversation_id: str, seat: dict) -> str:
    note = " ".join(str(note_text or "").split())[:500]
    if not note:
        return "No note was saved."

    def _mut(doc: dict) -> None:
        doc.setdefault("notes", []).append({
            "id": new_id("note"),
            "conversation_id": conversation_id,
            "seat_id": seat["id"],
            "seat_name": seat["name"],
            "note": note,
            "created_at": now_iso(),
        })

    update(username, _mut)
    return "Saved for the table: " + note


def run_round(
    username: str,
    prompt: str,
    seat_id: str = "",
    keys: dict[str, str] | None = None,
    registry: ProviderRegistry | None = None,
) -> Iterator[dict]:
    registry = registry or REGISTRY
    keys = keys or {}
    prompt = (prompt or "").strip()
    if not prompt:
        raise HubError("Write a prompt first.")
    if len(prompt) > 4000:
        raise HubError("That prompt is too long.")

    doc = load(username)
    seats = ordered_seats(doc)
    if seat_id:
        seats = [seat for seat in seats if seat["id"] == seat_id]
        if not seats:
            raise HubError("That seat is not at the table.")
    if not seats:
        raise HubError("Seat someone before you start a round.")

    prepared = _prepare(username, prompt, seats)
    conversation_id = prepared["conversation_id"]
    notes = prepared["notes"]
    history = _history(prepared["messages"])
    machine = StateMachine()

    def go(nxt: str, **fields) -> dict:
        try:
            machine.transition(nxt)
        except Exception as exc:
            print(f"[round-table] illegal transition: {exc}", flush=True)
            return {
                "type": "error",
                "text": "The table lost its place in the round.",
                "provider_status": ProviderStatus.ERROR.value,
            }
        event = {"type": "state", "state": machine.state.value}
        event.update({k: v for k, v in fields.items() if v is not None})
        return event

    for index, seat in enumerate(seats):
        plugin = registry.get(seat.get("provider_id") or "")
        fields = {
            "seat_id": seat["id"],
            "seat_name": seat["name"],
            "provider_id": plugin.id if plugin else seat.get("provider_id") or "",
            "provider_label": plugin.disclosure_name if plugin else "",
        }
        event = go(RoundTableState.TURN_ASSIGNED, **fields)
        yield event
        if event["type"] == "error":
            return

        status = ProviderStatus.ERROR
        if plugin is not None:
            status = plugin.status(
                api_key=keys.get(plugin.id, ""),
                last_error=prepared["errors"].get(plugin.id, ""),
            )
        if plugin is None or status != ProviderStatus.LIVE:
            notice = _quiet_notice(seat, plugin, status)
            _save_notice(username, conversation_id, seat, notice)
            yield {"type": "notice", "text": notice, "seat_id": seat["id"], "seat_name": seat["name"]}
            event = _advance_after_skip(go, index, seats)
            yield event
            if event.get("state") == RoundTableState.DONE.value or event["type"] == "error":
                break
            continue

        outcome = yield from _speak(
            go=go,
            username=username,
            conversation_id=conversation_id,
            seat=seat,
            seats=seats,
            plugin=plugin,
            keys=keys,
            notes=notes,
            history=history,
            fields=fields,
        )
        if outcome == "stop":
            break
        if index < len(seats) - 1:
            nxt = seats[index + 1]
            event = go(
                RoundTableState.HANDOFF,
                seat_id=nxt["id"],
                seat_name=nxt["name"],
                from_seat_id=seat["id"],
                from_seat_name=seat["name"],
                provider_id=fields["provider_id"],
                provider_label=fields["provider_label"],
            )
            yield event
            if event["type"] == "error":
                return
        else:
            event = go(RoundTableState.DONE, seat_id=seat["id"], seat_name=seat["name"])
            yield event
            break

    _finish_turn(username, "done")
    if machine.state == RoundTableState.DONE:
        yield go(RoundTableState.IDLE)
    elif machine.state != RoundTableState.IDLE and RoundTableState.DONE in ALLOWED[machine.state]:
        event = go(RoundTableState.DONE)
        yield event
        if machine.state == RoundTableState.DONE:
            yield go(RoundTableState.IDLE)

    from roundtable.service import snapshot
    snap = snapshot(username)
    snap["type"] = "snapshot"
    yield snap


def _advance_after_skip(go, index: int, seats: list[dict]) -> dict:
    if index < len(seats) - 1:
        nxt = seats[index + 1]
        return go(
            RoundTableState.HANDOFF,
            seat_id=nxt["id"],
            seat_name=nxt["name"],
            from_seat_id=seats[index]["id"],
            from_seat_name=seats[index]["name"],
        )
    return go(RoundTableState.DONE, seat_id=seats[index]["id"], seat_name=seats[index]["name"])


def _quiet_notice(seat: dict, plugin: ProviderPlugin | None, status: ProviderStatus) -> str:
    name = seat["name"]
    provider = plugin.display_name if plugin else "That provider"
    if status == ProviderStatus.COMING_SOON:
        return f"{name} is seated, but {provider} is coming soon. No request was sent."
    if status == ProviderStatus.UNCONFIGURED:
        return f"{name} is ready, but {provider} needs an API key. No request was sent."
    if status == ProviderStatus.ERROR:
        return f"{name} could not reach {provider} last time. No request was sent."
    return f"{name} stayed quiet. No request was sent."


def _prepare(username: str, prompt: str, seats: list[dict]) -> dict:
    def _mut(doc: dict) -> dict:
        table = doc["tables"][0]
        now = now_iso()
        conv_id = table.get("active_conversation_id") or ""
        conversation = None
        for item in doc["conversations"]:
            if item["id"] == conv_id:
                conversation = item
                break
        if conversation is None:
            conversation = {
                "id": new_id("conv"),
                "table_id": table["id"],
                "title": prompt[:80],
                "created_at": now,
                "updated_at": now,
            }
            doc["conversations"].append(conversation)
            table["active_conversation_id"] = conversation["id"]
        conversation["updated_at"] = now
        doc["messages"].append({
            "id": new_id("msg"),
            "conversation_id": conversation["id"],
            "role": "user",
            "content": prompt,
            "seat_id": "",
            "seat_name": "",
            "provider_id": "",
            "provider_label": "",
            "ai_generated": False,
            "created_at": now,
        })
        turn = {
            "id": new_id("turn"),
            "conversation_id": conversation["id"],
            "state": "turn_assigned",
            "seat_id": seats[0]["id"],
            "prompt": prompt[:500],
            "tool_name": "",
            "handoff_to": "",
            "provider_status": "",
            "created_at": now,
            "updated_at": now,
        }
        doc["turns"].append(turn)
        return {
            "conversation_id": conversation["id"],
            "messages": conversation_messages(doc, conversation["id"]),
            "notes": list(doc.get("notes") or []),
            "errors": dict(doc.get("provider_errors") or {}),
            "turn_id": turn["id"],
        }

    return update(username, _mut)


def _save_notice(username: str, conversation_id: str, seat: dict, text: str) -> None:
    def _mut(doc: dict) -> None:
        doc["messages"].append({
            "id": new_id("msg"),
            "conversation_id": conversation_id,
            "role": "notice",
            "content": text,
            "seat_id": seat["id"],
            "seat_name": seat["name"],
            "provider_id": seat.get("provider_id") or "",
            "provider_label": "",
            "ai_generated": False,
            "created_at": now_iso(),
        })

    update(username, _mut)


def _save_assistant(username: str, conversation_id: str, seat: dict, plugin: ProviderPlugin, text: str) -> dict:
    message = {
        "id": new_id("msg"),
        "conversation_id": conversation_id,
        "role": "assistant",
        "content": text,
        "seat_id": seat["id"],
        "seat_name": seat["name"],
        "provider_id": plugin.id,
        "provider_label": plugin.disclosure_name,
        "ai_generated": True,
        "disclosure_label": ai_generated_label(plugin.disclosure_name),
        "created_at": now_iso(),
    }

    def _mut(doc: dict) -> None:
        doc["messages"].append(message)
        errors = doc.setdefault("provider_errors", {})
        errors.pop(plugin.id, None)
        turns = doc.get("turns") or []
        if turns:
            turns[-1]["state"] = "speaking"
            turns[-1]["seat_id"] = seat["id"]
            turns[-1]["provider_status"] = ProviderStatus.LIVE.value
            turns[-1]["updated_at"] = now_iso()

    update(username, _mut)
    return message


def _mark_error(username: str, plugin: ProviderPlugin, message: str) -> None:
    def _mut(doc: dict) -> None:
        doc.setdefault("provider_errors", {})[plugin.id] = message
        turns = doc.get("turns") or []
        if turns:
            turns[-1]["state"] = "done"
            turns[-1]["provider_status"] = ProviderStatus.ERROR.value
            turns[-1]["updated_at"] = now_iso()

    update(username, _mut)


def _finish_turn(username: str, state: str) -> None:
    def _mut(doc: dict) -> None:
        turns = doc.get("turns") or []
        if turns:
            turns[-1]["state"] = state
            turns[-1]["updated_at"] = now_iso()

    update(username, _mut)


def _speak(go, username, conversation_id, seat, seats, plugin, keys, notes, history, fields):
    event = go(RoundTableState.THINKING, **fields)
    yield event
    if event["type"] == "error":
        return "stop"

    working = list(history)
    parts: list[str] = []
    tool_rounds = 0
    while True:
        request = ProviderRequest(
            system=_system_prompt(seat, seats, notes, conversation_id),
            messages=working,
            api_key=keys.get(plugin.id, ""),
            tools=[REMEMBER_TOOL] if plugin.capabilities().tools else [],
        )
        buffer = ""
        tools = []
        error = ""
        spoke = False
        try:
            stream = plugin.stream(request)
        except ProviderUnavailable as exc:
            error = str(exc)
            stream = ()
        for item in stream:
            if item.kind == "text" and item.text:
                if not spoke:
                    event = go(RoundTableState.SPEAKING, **fields)
                    yield event
                    if event["type"] == "error":
                        return "stop"
                    spoke = True
                buffer += item.text
                yield {"type": "delta", "seat_id": seat["id"], "text": item.text}
            elif item.kind == "tool_call":
                tools.append(item)
            elif item.kind == "error":
                error = item.text or "The provider returned an error."
                break
        if error:
            if buffer.strip():
                _save_assistant(username, conversation_id, seat, plugin, buffer.strip())
            _mark_error(username, plugin, error)
            _save_notice(
                username,
                conversation_id,
                seat,
                f"{seat['name']} hit an error from {plugin.display_name}. {error}",
            )
            yield {
                "type": "error",
                "text": error,
                "seat_id": seat["id"],
                "provider_status": ProviderStatus.ERROR.value,
            }
            return "continue"
        if buffer.strip():
            parts.append(buffer.strip())
        if tools and tool_rounds < _MAX_TOOL_ROUNDS and plugin.capabilities().tools:
            call = tools[0]
            label = _TOOL_LABELS.get(call.tool_name, call.tool_name or "Tool")
            event = go(
                RoundTableState.TOOL_USE,
                tool_name=call.tool_name,
                tool_label=label,
                **fields,
            )
            yield event
            if event["type"] == "error":
                return "stop"
            if call.tool_name == "remember_for_table":
                result = _run_tool((call.tool_args or {}).get("note"), username, conversation_id, seat)
                notes.append({"conversation_id": conversation_id, "note": (call.tool_args or {}).get("note") or ""})
            else:
                result = "That tool is not available at this table."
            working = working + [
                ProviderMessage(
                    role="assistant",
                    content=buffer,
                    tool_calls=[ToolCall(id=call.tool_call_id or new_id("call"), name=call.tool_name, arguments=call.tool_args or {})],
                ),
                ProviderMessage(role="tool", content=result, tool_call_id=call.tool_call_id or "", name=call.tool_name),
            ]
            tool_rounds += 1
            yield {"type": "tool_result", "seat_id": seat["id"], "tool_name": call.tool_name, "text": result}
            event = go(RoundTableState.THINKING, **fields)
            yield event
            if event["type"] == "error":
                return "stop"
            continue
        break

    final = "\n\n".join(part for part in parts if part).strip()
    if final:
        message = _save_assistant(username, conversation_id, seat, plugin, final)
        history.append(ProviderMessage(role="assistant", content=final))
        yield {"type": "message", "message": message}
    elif not parts:
        _save_notice(username, conversation_id, seat, f"{seat['name']} had nothing to add.")
        yield {
            "type": "notice",
            "text": f"{seat['name']} had nothing to add.",
            "seat_id": seat["id"],
            "seat_name": seat["name"],
        }
    _finish_turn(username, "speaking" if final else "done")
    return "continue"
