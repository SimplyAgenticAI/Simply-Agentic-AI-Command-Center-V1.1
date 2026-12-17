"""Flask routes for the round table hub.

Registered from app.py. The page is the conversation view: an empty table
until the user seats someone, then the animated round table.
"""

from __future__ import annotations

import json

from flask import Blueprint, Response, jsonify, redirect, render_template, request, stream_with_context, url_for

from roundtable.orchestrator import run_round
from roundtable.service import add_builtin, add_custom, bootstrap, remove_seat, update_provider
from roundtable.state import preview_round
from roundtable.store import HubError, load
from roundtable.service import ordered_seats

round_table_bp = Blueprint("round_table", __name__)


def _user():
    from app import current_user
    user = current_user()
    if not user:
        return None, None
    username = (user.get("username") or "").strip()
    if not username:
        return None, None
    return username, user


def _keys(user: dict) -> dict[str, str]:
    from app import ANTHROPIC_API_KEY, OPENAI_API_KEY, _decrypt_field
    settings = (user or {}).get("settings") or {}
    openai_key = _decrypt_field((settings.get("openai_key") or "").strip()) or (OPENAI_API_KEY or "")
    claude_key = _decrypt_field(
        (settings.get("claude_key") or settings.get("anthropic_key") or "").strip()
    ) or (ANTHROPIC_API_KEY or "")
    return {"chatgpt": (openai_key or "").strip(), "claude": (claude_key or "").strip()}


def _csrf() -> str:
    from app import _csrf_token_for_session
    return _csrf_token_for_session()


@round_table_bp.get("/round-table")
def round_table_page():
    username, user = _user()
    if not username:
        return redirect(url_for("login"))
    payload = bootstrap(username, user, _keys(user))
    payload["csrf_token"] = _csrf()
    response = Response(render_template("round_table.html", boot=payload))
    response.headers["Cache-Control"] = "no-store"
    return response


@round_table_bp.get("/api/round-table/bootstrap")
def round_table_bootstrap():
    username, user = _user()
    if not username:
        return jsonify({"ok": False, "error": "Not authenticated"}), 401
    payload = bootstrap(username, user, _keys(user))
    payload["csrf_token"] = _csrf()
    return jsonify(payload)


@round_table_bp.post("/api/round-table/seats")
def round_table_add_seat():
    username, _user_row = _user()
    if not username:
        return jsonify({"ok": False, "error": "Not authenticated"}), 401
    payload = request.get_json(silent=True) or {}
    try:
        if payload.get("builtin"):
            seat = add_builtin(username, str(payload.get("builtin") or ""), str(payload.get("provider_id") or "chatgpt"))
        else:
            seat = add_custom(username, payload)
    except HubError as exc:
        return jsonify({"ok": False, "error": str(exc)}), exc.status
    return jsonify({"ok": True, "seat": seat})


@round_table_bp.post("/api/round-table/seats/<seat_id>")
def round_table_update_seat(seat_id: str):
    username, _user_row = _user()
    if not username:
        return jsonify({"ok": False, "error": "Not authenticated"}), 401
    payload = request.get_json(silent=True) or {}
    try:
        seat = update_provider(username, seat_id, str(payload.get("provider_id") or ""))
    except HubError as exc:
        return jsonify({"ok": False, "error": str(exc)}), exc.status
    return jsonify({"ok": True, "seat": seat})


@round_table_bp.delete("/api/round-table/seats/<seat_id>")
def round_table_remove_seat(seat_id: str):
    username, _user_row = _user()
    if not username:
        return jsonify({"ok": False, "error": "Not authenticated"}), 401
    try:
        remove_seat(username, seat_id)
    except HubError as exc:
        return jsonify({"ok": False, "error": str(exc)}), exc.status
    return jsonify({"ok": True})


@round_table_bp.post("/api/round-table/preview")
def round_table_preview():
    username, _user_row = _user()
    if not username:
        return jsonify({"ok": False, "error": "Not authenticated"}), 401
    doc = load(username)
    seats = [
        {"id": seat["id"], "name": seat["name"]}
        for seat in ordered_seats(doc)
    ]
    if not seats:
        return jsonify({"ok": False, "error": "Seat someone to preview the table."}), 400
    return jsonify({"ok": True, "events": preview_round(seats), "preview": True})


@round_table_bp.post("/api/round-table/turns")
def round_table_turn():
    username, user = _user()
    if not username:
        return jsonify({"ok": False, "error": "Not authenticated"}), 401
    payload = request.get_json(silent=True) or {}
    prompt = str(payload.get("prompt") or "")
    seat_id = str(payload.get("seat_id") or "").strip()

    def generate():
        try:
            for event in run_round(username, prompt, seat_id=seat_id, keys=_keys(user)):
                yield "data: " + json.dumps(event, ensure_ascii=False) + "\n\n"
        except HubError as exc:
            yield "data: " + json.dumps({"type": "error", "text": str(exc)}) + "\n\n"
        except Exception:
            yield "data: " + json.dumps({
                "type": "error",
                "text": "The round stopped before it finished.",
            }) + "\n\n"

    try:
        # Validate before opening the stream so a bad prompt is a normal JSON error.
        if not (prompt or "").strip():
            raise HubError("Write a prompt first.")
        if len(prompt.strip()) > 4000:
            raise HubError("That prompt is too long.")
    except HubError as exc:
        return jsonify({"ok": False, "error": str(exc)}), exc.status

    response = Response(stream_with_context(generate()), mimetype="text/event-stream")
    response.headers["Cache-Control"] = "no-cache"
    response.headers["X-Accel-Buffering"] = "no"
    return response
