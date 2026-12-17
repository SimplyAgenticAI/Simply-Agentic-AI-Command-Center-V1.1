"""Seat, table, and bootstrap operations for the round table hub."""

from __future__ import annotations

import re
from typing import Any

from roundtable import builtins
from roundtable.ids import new_id, now_iso
from roundtable.providers import REGISTRY
from roundtable.providers.base import ai_generated_label
from roundtable.state import FRAME_BEATS
from roundtable.store import HubError, load, update

_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
_MAX_SEATS = 12


def _clean(value: Any, limit: int) -> str:
    text = " ".join(str(value or "").replace("\x00", "").split())
    return text[:limit].strip()


def _provider_or_raise(provider_id: str):
    plugin = REGISTRY.get((provider_id or "").strip())
    if plugin is None:
        raise HubError("Choose a provider from the list.")
    return plugin


def _table(doc: dict) -> dict:
    tables = doc.get("tables") or []
    if not tables:
        raise HubError("The table is missing.", 500)
    return tables[0]


def add_builtin(username: str, key: str, provider_id: str) -> dict:
    spec = builtins.by_key(key)
    if spec is None:
        raise HubError("That built-in teammate is not in the catalog.")
    plugin = _provider_or_raise(provider_id)

    def _mut(doc: dict) -> dict:
        if any(seat.get("builtin_key") == spec["key"] for seat in doc["seats"]):
            raise HubError(f"{spec['name']} is already at the table.")
        if len(doc["seats"]) >= _MAX_SEATS:
            raise HubError("This table holds up to 12 seats.")
        seat = {
            "id": new_id("seat"),
            "table_id": _table(doc)["id"],
            "name": spec["name"],
            "role": spec["role"],
            "instructions": spec["instructions"],
            "provider_id": plugin.id,
            "color": spec["color"],
            "avatar": spec["avatar"],
            "builtin_key": spec["key"],
            "created_at": now_iso(),
        }
        doc["seats"].append(seat)
        _table(doc)["seat_ids"].append(seat["id"])
        _table(doc)["updated_at"] = now_iso()
        return seat

    return update(username, _mut)


def add_custom(username: str, payload: dict) -> dict:
    name = _clean(payload.get("name"), 40)
    role = _clean(payload.get("role"), 80)
    instructions = str(payload.get("instructions") or "").replace("\x00", "").strip()[:4000]
    color = (payload.get("color") or "").strip()
    avatar = _clean(payload.get("avatar"), 2)
    plugin = _provider_or_raise(str(payload.get("provider_id") or ""))
    if len(name) < 2:
        raise HubError("Give your teammate a name.")
    if not role:
        raise HubError("Give your teammate a role.")
    if len(instructions) < 8:
        raise HubError("Add a few instructions so they know how to show up.")
    if not _COLOR_RE.match(color):
        raise HubError("Choose a seat color.")
    if not avatar:
        avatar = name[:1].upper()

    def _mut(doc: dict) -> dict:
        if len(doc["seats"]) >= _MAX_SEATS:
            raise HubError("This table holds up to 12 seats.")
        folded = name.casefold()
        for seat in doc["seats"]:
            if str(seat.get("name") or "").casefold() == folded:
                raise HubError("Someone at the table already has that name.")
        seat = {
            "id": new_id("seat"),
            "table_id": _table(doc)["id"],
            "name": name,
            "role": role,
            "instructions": instructions,
            "provider_id": plugin.id,
            "color": color,
            "avatar": avatar,
            "builtin_key": "",
            "created_at": now_iso(),
        }
        doc["seats"].append(seat)
        _table(doc)["seat_ids"].append(seat["id"])
        _table(doc)["updated_at"] = now_iso()
        return seat

    return update(username, _mut)


def update_provider(username: str, seat_id: str, provider_id: str) -> dict:
    plugin = _provider_or_raise(provider_id)

    def _mut(doc: dict) -> dict:
        for seat in doc["seats"]:
            if seat["id"] == seat_id:
                seat["provider_id"] = plugin.id
                _table(doc)["updated_at"] = now_iso()
                return seat
        raise HubError("That seat is not at the table.", 404)

    return update(username, _mut)


def remove_seat(username: str, seat_id: str) -> None:
    def _mut(doc: dict) -> None:
        before = len(doc["seats"])
        doc["seats"] = [seat for seat in doc["seats"] if seat["id"] != seat_id]
        if len(doc["seats"]) == before:
            raise HubError("That seat is not at the table.", 404)
        table = _table(doc)
        table["seat_ids"] = [sid for sid in table.get("seat_ids") or [] if sid != seat_id]
        table["updated_at"] = now_iso()

    update(username, _mut)


def ordered_seats(doc: dict) -> list[dict]:
    table = _table(doc)
    by_id = {seat["id"]: seat for seat in doc.get("seats") or []}
    ordered = []
    for seat_id in table.get("seat_ids") or []:
        seat = by_id.get(seat_id)
        if seat:
            ordered.append(seat)
    return ordered


def active_conversation(doc: dict) -> dict | None:
    conv_id = _table(doc).get("active_conversation_id") or ""
    for conversation in doc.get("conversations") or []:
        if conversation["id"] == conv_id:
            return conversation
    return None


def conversation_messages(doc: dict, conversation_id: str) -> list[dict]:
    return [msg for msg in doc.get("messages") or [] if msg.get("conversation_id") == conversation_id]


def public_message(message: dict) -> dict:
    label = ""
    if message.get("ai_generated") and message.get("provider_label"):
        label = ai_generated_label(message["provider_label"])
    return {
        "id": message.get("id"),
        "conversation_id": message.get("conversation_id"),
        "role": message.get("role"),
        "content": message.get("content") or "",
        "seat_id": message.get("seat_id") or "",
        "seat_name": message.get("seat_name") or "",
        "provider_id": message.get("provider_id") or "",
        "provider_label": message.get("provider_label") or "",
        "ai_generated": bool(message.get("ai_generated")),
        "disclosure_label": label,
        "created_at": message.get("created_at") or "",
    }


def public_seat(seat: dict) -> dict:
    plugin = REGISTRY.get(seat.get("provider_id") or "")
    return {
        "id": seat["id"],
        "name": seat["name"],
        "role": seat["role"],
        "provider_id": seat["provider_id"],
        "provider_name": plugin.display_name if plugin else seat["provider_id"],
        "disclosure_name": plugin.disclosure_name if plugin else "",
        "color": seat["color"],
        "avatar": seat["avatar"],
        "builtin_key": seat.get("builtin_key") or "",
        "custom": not bool(seat.get("builtin_key")),
    }


def bootstrap(username: str, user: dict, keys: dict[str, str]) -> dict:
    def _ensure(doc: dict) -> dict:
        return doc

    doc = update(username, _ensure)
    conversation = active_conversation(doc)
    messages = conversation_messages(doc, conversation["id"]) if conversation else []
    seated_keys = {seat.get("builtin_key") for seat in doc["seats"] if seat.get("builtin_key")}
    catalog = []
    for item in builtins.catalog():
        catalog.append({
            "key": item["key"],
            "name": item["name"],
            "role": item["role"],
            "summary": item["summary"],
            "color": item["color"],
            "avatar": item["avatar"],
            "seated": item["key"] in seated_keys,
        })
    last_turn = None
    turns = doc.get("turns") or []
    if turns:
        last_turn = turns[-1]
    return {
        "ok": True,
        "csrf_token": "",
        "user": {
            "id": username,
            "username": username,
            "display_name": (user or {}).get("display_name") or username,
            "email": ((user or {}).get("email") or ""),
        },
        "workspace": doc["workspace"],
        "table": _table(doc),
        "seats": [public_seat(seat) for seat in ordered_seats(doc)],
        "builtins": catalog,
        "providers": REGISTRY.describe_all(keys, doc.get("provider_errors") or {}),
        "conversation": conversation,
        "messages": [public_message(msg) for msg in messages][-80:],
        "turn": last_turn,
        "frames": FRAME_BEATS,
        "states": list(FRAME_BEATS.keys()),
    }


def snapshot(username: str) -> dict:
    doc = load(username)
    conversation = active_conversation(doc)
    messages = conversation_messages(doc, conversation["id"]) if conversation else []
    return {
        "messages": [public_message(msg) for msg in messages][-80:],
        "notes": [
            note for note in (doc.get("notes") or [])
            if not conversation or note.get("conversation_id") == conversation["id"]
        ][-12:],
    }
