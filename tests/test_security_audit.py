"""Deep-audit fixes: sandbox, CSRF, sessions, Stripe retries, secrets, backups, clips."""
import tarfile
import sqlite3
from pathlib import Path

import pytest

import app as app_module


def _user(name, **extra):
    data = app_module.load_users()
    rec = app_module._new_user(name, "TestPass123!")
    rec.update(extra)
    data.setdefault("users", {})[name] = rec
    app_module.save_users(data)
    app_module._invalidate_users_cache()


def _drop(*names):
    data = app_module.load_users()
    for name in names:
        (data.get("users") or {}).pop(name, None)
    app_module.save_users(data)
    app_module._invalidate_users_cache()


def _session(client, name):
    with client.session_transaction() as s:
        s["user"] = name
        s["sv"] = int(((app_module.load_users().get("users") or {}).get(name) or {}).get("session_version") or 0)
    token = client.get("/api/csrf_token").get_json()["csrf_token"]
    return {"X-CSRF-Token": token}


def test_visual_iframes_are_not_same_origin():
    html = Path("templates/index.html").read_text(encoding="utf-8")
    assert "allow-scripts allow-same-origin" not in html
    assert html.count('sandbox="allow-scripts"') + html.count("sandbox='allow-scripts'") + html.count('sandbox = "allow-scripts"') >= 1
    assert "postMessage" in html


def test_invite_join_requires_csrf_and_accepts_it(client, monkeypatch):
    app_module._save_team_invites({"invitetok": {"owner": "ownerx", "email": "a@b.co", "used": False}})
    _user("ownerx")
    monkeypatch.setattr(app_module, "_accept_invite", lambda *a, **k: (True, "Welcome aboard"))
    try:
        page = client.get("/team/join/invitetok")
        assert page.status_code == 200
        html = page.get_data(as_text=True)
        assert "_csrf_token" in html
        blocked = client.post("/team/join/invitetok", data={
            "username": "joiner1", "password": "TestPass123!", "password2": "TestPass123!",
        })
        assert blocked.status_code == 403
        token = html.split("name='_csrf_token' value='", 1)[1].split("'", 1)[0]
        ok = client.post("/team/join/invitetok", data={
            "username": "joiner1", "password": "TestPass123!", "password2": "TestPass123!",
            "_csrf_token": token,
        })
        assert ok.status_code == 200
        assert "Welcome" in ok.get_data(as_text=True)
    finally:
        _drop("ownerx", "joiner1")


def test_webhook_post_is_not_blocked_by_csrf(client, monkeypatch):
    monkeypatch.setattr(app_module, "_load_webhooks", lambda: {"webhooks": {
        "hooktok": {"owner": "o", "teammate": "Alex", "stack_name": "S", "secret": ""},
    }})
    monkeypatch.setattr(app_module, "_load_saved_stacks", lambda o, t: {"stacks": {"S": {"steps": []}}})
    monkeypatch.setattr(app_module, "_normalize_steps", lambda steps: [])
    monkeypatch.setattr(app_module, "_init_run", lambda **k: {"id": "run1"})
    monkeypatch.setattr(app_module, "_persist_run", lambda run: None)
    monkeypatch.setattr(app_module, "_run_action_stack_engine", lambda run: None)
    monkeypatch.setattr(app_module, "_save_webhooks", lambda data: None)
    monkeypatch.setattr(app_module, "_os_log", lambda *a, **k: None)
    r = client.post("/webhook/hooktok", json={"input": "hi"})
    assert r.status_code == 200 and r.get_json()["ok"] is True


def test_password_change_revokes_other_sessions(flask_app):
    name = "svuser"
    _user(name)
    try:
        a = flask_app.test_client()
        b = flask_app.test_client()
        for c in (a, b):
            assert c.post("/login", data={"username": name, "password": "TestPass123!"}).status_code in (302, 303)
        ha = {"X-CSRF-Token": a.get("/api/csrf_token").get_json()["csrf_token"]}
        changed = a.post("/api/user/change_password", headers=ha, json={
            "current_password": "TestPass123!", "new_password": "TestPass456!", "confirm_password": "TestPass456!",
        })
        assert changed.status_code == 200
        assert b.get("/api/me").status_code == 401
        assert a.get("/api/me").status_code == 401
    finally:
        _drop(name)


def test_stripe_checkout_failure_is_retryable(client, monkeypatch):
    monkeypatch.setattr(app_module, "_stripe_verify_webhook", lambda p, s: (True, {
        "id": "evt_audit_fail", "type": "checkout.session.completed",
        "data": {"object": {"id": "cs_audit", "customer": "cus", "customer_details": {"email": "a@b.co"}}},
    }))
    def _boom(*a, **k):
        raise RuntimeError("seat write failed")
    monkeypatch.setattr(app_module, "_generate_seat_for_stripe", _boom)
    r = client.post("/stripe/webhook", data=b"{}")
    assert r.status_code == 500
    seen = app_module.load_json(app_module.DATA / "stripe_events.json", {}) or {}
    assert "evt_audit_fail" not in seen
    monkeypatch.setattr(app_module, "_generate_seat_for_stripe", lambda *a, **k: None)
    ok = client.post("/stripe/webhook", data=b"{}")
    assert ok.status_code == 200
    seen = app_module.load_json(app_module.DATA / "stripe_events.json", {}) or {}
    assert "evt_audit_fail" in seen
    again = client.post("/stripe/webhook", data=b"{}")
    assert again.get_json().get("duplicate") is True


def test_smtp_password_and_extension_key_are_encrypted(monkeypatch):
    monkeypatch.setattr(app_module, "_FERNET", object())
    monkeypatch.setattr(app_module, "_encrypt_field", lambda v: "enc:" + v)
    monkeypatch.setattr(app_module, "_decrypt_field", lambda v: v[4:] if str(v).startswith("enc:") else v)
    name = "secretuser"
    _user(name)
    try:
        stored = {}
        def _save(uname, fn):
            data = app_module.load_users()
            rec = data["users"][uname]
            fn(rec)
            stored["pass"] = rec["settings"]["smtp"]["pass"]
            data["users"][uname] = rec
            app_module.save_users(data)
        monkeypatch.setattr(app_module, "update_user", _save)
        u = app_module.load_users()["users"][name]
        u["settings"] = {"smtp": {"pass": "plain-secret", "user": "a@b.co"}}
        out = app_module._user_smtp_settings(u)
        assert out["pass"] == "plain-secret"
        assert stored["pass"] == "enc:plain-secret"
        data = app_module.load_users()
        data["users"][name].setdefault("settings", {})["extension_api_key"] = "abc123key"
        app_module.save_users(data)
        app_module._invalidate_users_cache()
        assert app_module._ext_api_key_for_user(name) == "abc123key"
        saved = (app_module.load_users()["users"][name]["settings"]["extension_api_key"])
        assert saved == "enc:abc123key"
        assert app_module._ext_authenticate(type("R", (), {"headers": {"X-SA-Extension-Key": "abc123key"}})()) == name
    finally:
        _drop(name)


def test_backup_uses_sqlite_backup_and_warns_without_bucket(monkeypatch, capsys):
    db = app_module.DATA / "users.db"
    existed = db.exists()
    conn = sqlite3.connect(str(db))
    conn.execute("create table if not exists t(x)")
    conn.execute("insert into t values (1)")
    conn.commit()
    conn.close()
    monkeypatch.setattr(app_module, "BACKUP_S3_BUCKET", "")
    monkeypatch.setattr(app_module, "BACKUP_KEEP", 14)
    before = set(app_module.BACKUP_DIR.glob("data_*.tar.gz"))
    app_module._run_backup()
    new = set(app_module.BACKUP_DIR.glob("data_*.tar.gz")) - before
    assert new
    archive = next(iter(new))
    with tarfile.open(archive, "r:gz") as tar:
        member = tar.extractfile("data/users.db")
        assert member is not None
        raw = member.read()
    assert b"SQLite format 3" in raw[:16]
    err = capsys.readouterr().out
    assert "BACKUP_S3_BUCKET" in err
    if not existed:
        db.unlink(missing_ok=True)


def test_video_id_rejects_path_traversal(flask_app):
    name = "viduser"
    _user(name)
    try:
        c = flask_app.test_client()
        h = _session(c, name)
        for path in ("/api/video/autoclip", "/api/video/export"):
            r = c.post(path, headers=h, json={"video_id": "../etc/passwd", "start": 0, "end": 1})
            assert r.status_code == 400
    finally:
        _drop(name)


def test_video_stream_requires_owner(flask_app):
    name = "vidowner"
    _user(name)
    vid = "ab12cd34"
    vid_dir = app_module._VE_TEMP / vid
    vid_dir.mkdir(parents=True, exist_ok=True)
    (vid_dir / "original.mp4").write_bytes(b"not-a-real-video")
    (vid_dir / "owner").write_text("someoneelse", encoding="utf-8")
    try:
        c = flask_app.test_client()
        h = _session(c, name)
        assert c.get(f"/api/video/stream/{vid}", headers=h).status_code == 404
        (vid_dir / "owner").write_text(name, encoding="utf-8")
        owned = c.get(f"/api/video/stream/{vid}", headers=h)
        assert owned.status_code == 200
    finally:
        _drop(name)
        for p in vid_dir.glob("*"):
            p.unlink(missing_ok=True)
        vid_dir.rmdir()


def test_public_clip_link_expires(client, monkeypatch):
    tok = app_module._vc_signer().dumps(["alice", "clip1"])
    monkeypatch.setattr(app_module, "CLIP_LINK_DAYS", -1)
    assert client.get(f"/vclip/{tok}.mp4").status_code == 404


def test_public_base_url_falls_back_to_misspelled_name(monkeypatch, capsys):
    monkeypatch.delenv("PUBLIC_BASE_URL", raising=False)
    monkeypatch.delenv("RENDER", raising=False)
    monkeypatch.setenv("PUBLIC_BACE_URL", "https://example.test")
    assert app_module._resolve_public_base_url() == "https://example.test"
    assert "PUBLIC_BASE_URL" in capsys.readouterr().out


def test_public_base_url_ignores_misspelled_name_when_set(monkeypatch, capsys):
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://www.simplyagenticai.com")
    monkeypatch.setenv("PUBLIC_BACE_URL", "https://wrong.example")
    assert app_module._resolve_public_base_url() == "https://www.simplyagenticai.com"
    assert "PUBLIC_BACE_URL" not in capsys.readouterr().out


def test_gunicorn_config_sets_threads():
    text = Path("gunicorn.conf.py").read_text(encoding="utf-8")
    assert 'worker_class = "gthread"' in text
    assert 'os.environ.get("GUNICORN_THREADS", "4")' in text
    assert "max_requests = 5000" in text
    assert "max_requests_jitter = 500" in text
    assert "workers = 1" in text
    assert "timeout" in text
    proc = Path("Procfile").read_text(encoding="utf-8")
    assert proc.strip() == "web: gunicorn app:app"
