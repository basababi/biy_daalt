"""Automated security, functionality, and integration test suite for SecFileGuard."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import pytest
from werkzeug.serving import make_server

from agent import FileMonitorAgent
from secmon import load_config
from secmon.certs import ensure_tls_certs
from secmon.models import AuditLog
from secmon.risk_engine import RiskEngine
from secmon.security import (
    compute_sha256,
    hash_password,
    inspect_magic_bytes,
    safe_resolve_under,
    sign_agent_payload,
    validate_password_strength,
    verify_password,
)
from server import create_app


@pytest.fixture()
def app_ctx(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("SECMON_SECRET_KEY", raising=False)
    monkeypatch.delenv("SECMON_AGENT_TOKEN", raising=False)
    app = create_app(
        config_override={
            "testing": True,
            "server": {
                "use_https": False,
                "database_path": "database.db",
                "cert_file": "certs/server.crt",
                "key_file": "certs/server.key",
                "max_failed_logins": 3,
                "lockout_minutes": 5,
            },
            "agent": {
                "watch_dir": "watched",
                "quarantine_dir": "quarantine",
                "buffer_file": "logs/agent_buffer.jsonl",
            },
            "logging": {
                "logs_dir": "logs",
                "reports_dir": "reports",
            },
        },
        base_dir=tmp_path,
    )
    return app, tmp_path


def _login(client, username: str, password: str) -> str:
    resp = client.post("/api/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.get_data(as_text=True)
    return resp.get_json()["csrf_token"]


def test_password_hashing_and_policy():
    ok, _ = validate_password_strength("weak")
    assert not ok
    ok, _ = validate_password_strength("StrongPass1")
    assert ok

    hashed = hash_password("StrongPass1")
    assert verify_password("StrongPass1", hashed)
    assert not verify_password("WrongPass1", hashed)


def test_path_traversal_and_magic_bytes(tmp_path: Path):
    base = tmp_path / "watched"
    base.mkdir()
    with pytest.raises(ValueError):
        safe_resolve_under(base, "../../etc/passwd")
    with pytest.raises(ValueError):
        safe_resolve_under(base, "/etc/passwd")

    valid = safe_resolve_under(base, "sub/doc.txt")
    assert valid == (base / "sub" / "doc.txt").resolve()

    fake_txt = base / "payload.txt"
    fake_txt.write_bytes(b"MZ\x90\x00\x03\x00\x00\x00FAKE_PE")
    suspicious, reason = inspect_magic_bytes(fake_txt)
    assert suspicious
    assert "PE" in (reason or "")


def test_tls_certificate_generation(tmp_path: Path):
    cert_p, key_p = ensure_tls_certs(tmp_path / "certs/server.crt", tmp_path / "certs/server.key")
    assert cert_p.exists() and key_p.exists()
    assert b"BEGIN CERTIFICATE" in cert_p.read_bytes()
    assert b"BEGIN PRIVATE KEY" in key_p.read_bytes()


def test_risk_engine_rules():
    cfg = load_config()["detection"]
    engine = RiskEngine(cfg)

    # 1. Baseline mismatch -> CRITICAL
    ev_tamper = engine.evaluate(
        agent_id="a1",
        event_type="modified",
        relative_path="system_policy.txt",
        sha256_after="deadbeef",
        file_size=120,
        baseline_hash="01234567",
        baseline_status="MATCHED",
    )
    assert ev_tamper.risk_level == "CRITICAL"
    assert ev_tamper.risk_score >= 90

    # 2. Double extension -> CRITICAL
    ev_double = engine.evaluate(
        agent_id="a1",
        event_type="created",
        relative_path="invoice.pdf.exe",
        sha256_after="abcd",
        file_size=1024,
        baseline_hash=None,
        baseline_status=None,
    )
    assert ev_double.risk_level == "CRITICAL"
    assert any(a.rule_code == "RULE_DOUBLE_EXTENSION" for a in ev_double.alerts)

    # 3. Sensitive pattern (.env) -> HIGH
    ev_env = engine.evaluate(
        agent_id="a1",
        event_type="created",
        relative_path=".env",
        sha256_after="abcd",
        file_size=64,
        baseline_hash=None,
        baseline_status=None,
    )
    assert ev_env.risk_level == "HIGH"

    # 4. Burst activity -> CRITICAL
    burst_hits = []
    for i in range(cfg["burst_threshold_count"]):
        res = engine.evaluate(
            agent_id="burst-agent",
            event_type="modified",
            relative_path=f"file_{i}.txt",
            sha256_after=f"hash_{i}",
            file_size=10,
            baseline_hash=None,
            baseline_status=None,
        )
        burst_hits.extend(res.alerts)
    assert any(a.rule_code == "RULE_BURST_ACTIVITY" for a in burst_hits)


def test_rbac_and_lockout(app_ctx):
    app, _ = app_ctx
    client = app.test_client()

    # Unauthenticated blocked
    assert client.get("/api/dashboard/summary").status_code == 401

    # Viewer login: can view dashboard, cannot create files or manage users
    csrf_v = _login(client, "viewer", "1234")
    assert client.get("/api/dashboard/summary").status_code == 200
    assert client.get("/api/files").status_code == 200
    deny_create = client.post(
        "/api/files/create",
        headers={"X-CSRF-Token": csrf_v},
        json={"relative_path": "x.txt", "content": "hi"},
    )
    assert deny_create.status_code == 403
    assert client.get("/api/users").status_code == 403

    # Analyst login: can create files & generate reports, cannot manage rules or users
    client.get("/logout")
    csrf_a = _login(client, "analyst", "1234")
    ok_create = client.post(
        "/api/files/create",
        headers={"X-CSRF-Token": csrf_a},
        json={"relative_path": "analyst_note.txt", "content": "normal log"},
    )
    assert ok_create.status_code == 201
    assert client.get("/api/users").status_code == 403

    # Account lockout after 3 failed logins on viewer
    client.get("/logout")
    for _ in range(3):
        r = client.post("/api/login", json={"username": "viewer", "password": "WrongPassword1"})
        assert r.status_code == 401
    r_locked = client.post("/api/login", json={"username": "viewer", "password": "1234"})
    assert r_locked.status_code == 401
    assert "түгжигд" in r_locked.get_json()["error"]


def test_file_lifecycle_quarantine_reports_and_audit_chain(app_ctx):
    app, tmp_path = app_ctx
    client = app.test_client()
    csrf = _login(client, "admin", "1234")

    # Create suspicious file -> triggers HIGH alert
    r_sus = client.post(
        "/api/files/create",
        headers={"X-CSRF-Token": csrf},
        json={"relative_path": "evil_drop.ps1", "content": "Write-Host 'test'"},
    )
    assert r_sus.status_code == 201

    alerts_res = client.get("/api/alerts?severity=HIGH").get_json()["alerts"]
    assert any(a["relative_path"] == "evil_drop.ps1" for a in alerts_res)

    # Quarantine and restore
    r_quar = client.post(
        "/api/files/quarantine",
        headers={"X-CSRF-Token": csrf},
        json={"relative_path": "evil_drop.ps1"},
    )
    assert r_quar.status_code == 200
    q_name = r_quar.get_json()["quarantined_as"]
    assert not (tmp_path / "watched/evil_drop.ps1").exists()
    assert (tmp_path / "quarantine" / q_name).exists()

    r_rest = client.post(
        "/api/files/restore",
        headers={"X-CSRF-Token": csrf},
        json={"filename": q_name},
    )
    assert r_rest.status_code == 200
    assert (tmp_path / "watched/evil_drop.ps1").exists()

    # Path traversal via API blocked and audited
    r_trav = client.post(
        "/api/files/create",
        headers={"X-CSRF-Token": csrf},
        json={"relative_path": "../../pwn.txt", "content": "nope"},
    )
    assert r_trav.status_code == 400

    # Generate reports in xlsx, csv, html
    for fmt in ("xlsx", "csv", "html"):
        r_rep = client.post(
            "/api/reports/generate",
            headers={"X-CSRF-Token": csrf},
            json={"format": fmt, "report_type": "full_security_summary"},
        )
        assert r_rep.status_code == 201
        fname = r_rep.get_json()["report"]["filename"]
        assert (tmp_path / "reports" / fname).exists()
        dl = client.get(f"/api/reports/download/{fname}")
        assert dl.status_code == 200

    # Audit chain verification succeeds before tampering
    verify_ok = client.get("/api/audit/verify").get_json()
    assert verify_ok["valid"] is True
    assert verify_ok["broken_ids"] == []

    # Simulate direct DB log tampering -> verification detects exact row!
    SessionLocal = app.extensions["secmon"]["SessionLocal"]
    with SessionLocal() as db:
        first_row = db.get(AuditLog, 1)
        assert first_row is not None
        first_row.details = "TAMPERED_BY_ATTACKER"
        db.commit()

    verify_tampered = client.get("/api/audit/verify").get_json()
    assert verify_tampered["valid"] is False
    assert 1 in verify_tampered["broken_ids"]


def test_agent_auth_and_live_watchdog_integration(app_ctx):
    app, tmp_path = app_ctx
    sec_ext = app.extensions["secmon"]
    token = sec_ext["agent_token"]

    # Reject bad agent token
    client = app.test_client()
    bad_resp = client.post("/api/agent/heartbeat", json={"agent_id": "fake"}, headers={"X-Agent-Token": "wrong"})
    assert bad_resp.status_code == 401

    # Start real HTTP server in thread on ephemeral port
    srv = make_server("127.0.0.1", 0, app, threaded=True)
    port = srv.server_port
    srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
    srv_thread.start()

    cfg = load_config()
    cfg["server"]["cert_file"] = str(tmp_path / "certs/server.crt")
    cfg["agent"]["agent_id"] = "pytest-agent"
    cfg["agent"]["watch_dir"] = str(tmp_path / "watched")
    cfg["agent"]["buffer_file"] = str(tmp_path / "logs/agent_buffer.jsonl")
    cfg["agent"]["observer_mode"] = "polling"
    cfg["agent"]["poll_interval_seconds"] = 0.2
    cfg["agent"]["debounce_seconds"] = 0.1
    cfg["agent"]["heartbeat_interval_seconds"] = 2
    cfg["logging"]["logs_dir"] = str(tmp_path / "logs")

    agent = FileMonitorAgent(
        cfg,
        server_url=f"http://127.0.0.1:{port}",
        watch_dir=tmp_path / "watched",
        token=token,
        observer_mode="polling",
    )
    agent.start()
    try:
        # 1. Create a file directly on disk -> agent detects & notifies server
        new_file = tmp_path / "watched/live_test.txt"
        new_file.write_text("initial content", encoding="utf-8")

        # 2. Tamper with existing baseline file -> triggers CRITICAL baseline mismatch alert
        policy_file = tmp_path / "watched/system_policy.txt"
        policy_file.write_text("UNAUTHORIZED EDIT", encoding="utf-8")

        deadline = time.monotonic() + 8.0
        found_create = False
        found_tamper = False
        csrf = _login(client, "admin", "1234")
        while time.monotonic() < deadline and not (found_create and found_tamper):
            evs = client.get("/api/events?limit=50").get_json()["events"]
            found_create = any(e["relative_path"] == "live_test.txt" and e["event_type"] == "created" for e in evs)
            found_tamper = any(
                e["relative_path"] == "system_policy.txt" and e["risk_level"] == "CRITICAL" for e in evs
            )
            time.sleep(0.2)

        assert found_create, "Watchdog agent did not report created file to server"
        assert found_tamper, "Baseline tamper was not escalated as CRITICAL"

        # 3. Verify offline buffer & flush recovery
        agent._buffer_event(
            {
                "agent_id": "pytest-agent",
                "event_type": "created",
                "relative_path": "buffered_offline.txt",
                "sha256_after": compute_sha256(new_file),
                "file_size": 15,
            }
        )
        flushed = agent.flush_buffered_events()
        assert flushed == 1
        evs_after = client.get("/api/events?q=buffered_offline.txt").get_json()["events"]
        assert len(evs_after) == 1
        assert csrf
    finally:
        agent.stop()
        srv.shutdown()


def test_ui_templates_rules_users_and_https_agent_tls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("SECMON_SECRET_KEY", raising=False)
    monkeypatch.delenv("SECMON_AGENT_TOKEN", raising=False)
    app = create_app(
        config_override={
            "testing": True,
            "server": {
                "use_https": True,
                "database_path": "database.db",
                "cert_file": "certs/server.crt",
                "key_file": "certs/server.key",
            },
            "agent": {
                "watch_dir": "watched",
                "quarantine_dir": "quarantine",
                "buffer_file": "logs/agent_buffer.jsonl",
            },
            "logging": {"logs_dir": "logs", "reports_dir": "reports"},
        },
        base_dir=tmp_path,
    )
    client = app.test_client()
    assert client.get("/login").status_code == 200
    csrf = _login(client, "admin", "1234")

    for route in ("/", "/files", "/alerts", "/logs", "/rules", "/users", "/reports"):
        resp = client.get(route)
        assert resp.status_code == 200, f"Route {route} failed"

    # Rule toggle & policy update
    rules = client.get("/api/rules").get_json()["rules"]
    assert len(rules) >= 9
    assert client.put(f"/api/rules/{rules[0]['id']}", headers={"X-CSRF-Token": csrf}, json={"enabled": True}).status_code == 200
    assert client.put("/api/policy", headers={"X-CSRF-Token": csrf}, json={"max_file_size_mb": 25}).status_code == 200

    # User creation & update
    u_resp = client.post(
        "/api/users",
        headers={"X-CSRF-Token": csrf},
        json={"username": "soc_op1", "full_name": "SOC Operator", "role": "analyst", "password": "SocUser2026!"},
    )
    assert u_resp.status_code == 201
    uid = u_resp.get_json()["user"]["id"]
    assert client.patch(f"/api/users/{uid}", headers={"X-CSRF-Token": csrf}, json={"role": "viewer"}).status_code == 200

    # Integrity scan endpoint
    scan_res = client.post("/api/files/scan", headers={"X-CSRF-Token": csrf}, json={})
    assert scan_res.status_code == 200
    assert scan_res.get_json()["summary"]["scanned_files"] >= 3

    # Real HTTPS + TLS certificate verification between Watchdog Agent and Flask HTTPS Server
    sec_ext = app.extensions["secmon"]
    ssl_ctx = (str(sec_ext["cert_path"]), str(sec_ext["key_path"]))
    srv = make_server("127.0.0.1", 0, app, threaded=True, ssl_context=ssl_ctx)
    port = srv.server_port
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    cfg = load_config()
    cfg["server"]["cert_file"] = str(sec_ext["cert_path"])
    cfg["agent"]["agent_id"] = "https-tls-agent"
    cfg["agent"]["watch_dir"] = str(tmp_path / "watched")
    cfg["agent"]["buffer_file"] = str(tmp_path / "logs/agent_buffer.jsonl")
    cfg["agent"]["tls_verify"] = True
    cfg["agent"]["poll_interval_seconds"] = 0.2
    cfg["agent"]["debounce_seconds"] = 0.1
    cfg["logging"]["logs_dir"] = str(tmp_path / "logs")

    agent = FileMonitorAgent(
        cfg,
        server_url=f"https://127.0.0.1:{port}",
        watch_dir=tmp_path / "watched",
        token=sec_ext["agent_token"],
        observer_mode="polling",
    )
    agent.start()
    try:
        (tmp_path / "watched/tls_verified_doc.txt").write_text("encrypted transport check", encoding="utf-8")
        deadline = time.monotonic() + 8.0
        seen_tls_event = False
        while time.monotonic() < deadline and not seen_tls_event:
            evs = client.get("/api/events?q=tls_verified_doc.txt").get_json()["events"]
            seen_tls_event = len(evs) > 0
            time.sleep(0.2)
        assert seen_tls_event, "HTTPS TLS verified agent failed to deliver Watchdog event"
    finally:
        agent.stop()
        srv.shutdown()


def test_docx_and_binary_readonly_preview(app_ctx):
    import zipfile

    app, tmp_path = app_ctx
    client = app.test_client()
    _login(client, "admin", "1234")

    docx_path = tmp_path / "watched/sample.docx"
    with zipfile.ZipFile(docx_path, "w") as zf:
        zf.writestr(
            "word/document.xml",
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            "<w:body><w:p><w:r><w:t>Сайн байна уу DOCX тест</w:t></w:r></w:p></w:body></w:document>",
        )

    res = client.get("/api/files/content?path=sample.docx")
    assert res.status_code == 200
    payload = res.get_json()
    assert payload["editable"] is False
    assert payload["is_binary"] is True
    assert payload["preview_type"] == "docx"
    assert "Сайн байна уу DOCX тест" in payload["content"]

    dl = client.get("/api/files/download?path=sample.docx")
    assert dl.status_code == 200

    bin_path = tmp_path / "watched/raw.bin"
    bin_path.write_bytes(b"\x00\x01\x02\x03BINARY")
    res_bin = client.get("/api/files/content?path=raw.bin").get_json()
    assert res_bin["editable"] is False
    assert res_bin["preview_type"] == "binary"


def test_top_level_flask_app_entrypoint_for_vercel():
    from flask import Flask
    import server

    assert hasattr(server, "app")
    assert isinstance(server.app, Flask)
    c = server.app.test_client()
    assert c.get("/health").status_code == 200
    assert c.get("/login").status_code == 200
