"""Per-user JSON store for the round table hub.

Lives under the app DATA directory, which is the persistent disk in production.
This draft does not write anywhere else. The file starts with an empty seat list.
"""

from __future__ import annotations

import json
import os
import re
import threading
from pathlib import Path
from typing import Any, Callable

from roundtable.ids import new_id, now_iso


_LOCKS: dict[str, threading.Lock] = {}
_LOCKS_GUARD = threading.Lock()


class HubError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def _lock_for(username: str) -> threading.Lock:
    with _LOCKS_GUARD:
        lock = _LOCKS.get(username)
        if lock is None:
            lock = threading.Lock()
            _LOCKS[username] = lock
        return lock


def _safe(username: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]+", "_", (username or "anon"))[:80]
    return cleaned or "anon"


def root_dir() -> Path:
    override = (os.getenv("ROUND_TABLE_DATA_DIR") or "").strip()
    if override:
        return Path(override)
    try:
        from app import DATA
        return Path(DATA) / "round_table"
    except Exception:
        base = (os.getenv("DATA_DIR") or "data").strip() or "data"
        return Path(base) / "round_table"


def path_for(username: str) -> Path:
    return root_dir() / f"{_safe(username)}.json"


def empty_doc(owner_id: str) -> dict[str, Any]:
    now = now_iso()
    workspace_id = new_id("ws")
    table_id = new_id("tbl")
    return {
        "workspace": {
            "id": workspace_id,
            "owner_id": owner_id,
            "name": "My workspace",
            "table_ids": [table_id],
            "created_at": now,
            "updated_at": now,
        },
        "tables": [{
            "id": table_id,
            "workspace_id": workspace_id,
            "owner_id": owner_id,
            "name": "My table",
            "seat_ids": [],
            "active_conversation_id": "",
            "created_at": now,
            "updated_at": now,
        }],
        "seats": [],
        "conversations": [],
        "messages": [],
        "turns": [],
        "notes": [],
        "provider_errors": {},
    }


def _read(username: str) -> dict[str, Any]:
    path = path_for(username)
    if not path.exists():
        return empty_doc(username)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return empty_doc(username)
    if not isinstance(data, dict) or not data.get("tables"):
        return empty_doc(username)
    data.setdefault("seats", [])
    data.setdefault("conversations", [])
    data.setdefault("messages", [])
    data.setdefault("turns", [])
    data.setdefault("notes", [])
    data.setdefault("provider_errors", {})
    return data


def _write(username: str, doc: dict[str, Any]) -> None:
    doc["messages"] = list(doc.get("messages") or [])[-300:]
    doc["turns"] = list(doc.get("turns") or [])[-80:]
    doc["notes"] = list(doc.get("notes") or [])[-80:]
    workspace = doc.get("workspace") or {}
    workspace["updated_at"] = now_iso()
    doc["workspace"] = workspace
    path = path_for(username)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(path)


def update(username: str, mutator: Callable[[dict[str, Any]], Any]) -> Any:
    with _lock_for(username):
        doc = _read(username)
        result = mutator(doc)
        _write(username, doc)
        return result


def load(username: str) -> dict[str, Any]:
    with _lock_for(username):
        return _read(username)
