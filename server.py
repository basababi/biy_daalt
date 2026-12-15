"""SecFileGuard — System File Management and Security Monitoring HTTPS Server."""

from __future__ import annotations

import datetime as dt
import functools
import gzip
import hashlib
import io
import json
import logging
import os
import queue
import secrets
import shutil
import socket
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
import zipfile
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Callable
from werkzeug.serving import WSGIRequestHandler

from flask import (
    Flask,
    Response,
    abort,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    send_from_directory,
    session,
    stream_with_context,
    url_for,
)
from sqlalchemy import desc, func, select

from secmon import BASE_DIR, load_config, resolve_project_path, save_config
from secmon.certs import ensure_tls_certs, get_or_create_secret
from secmon.models import (
    AgentNode,
    AuditLog,
    DetectionRule,
    FileBaseline,
    FileEvent,
    ManagedFile,
    ReportRecord,
    SecurityAlert,
    User,
    create_db_engine,
    init_database,
    utc_now,
)
from secmon.risk_engine import SEVERITY_ORDER, RiskEngine
from secmon.security import (
    VALID_ROLES,
    compute_audit_entry_hash,
    compute_sha256,
    has_permission,
    hash_password,
    inspect_magic_bytes,
    normalize_relative_path,
    safe_resolve_under,
    sanitize_allowed_extensions,
    validate_password_strength,
    verify_agent_request,
    verify_password,
)


class EventBroker:
    """Thread-safe Server-Sent Events (SSE) broadcaster for real-time dashboard updates."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subscribers: list[queue.Queue[str]] = []

    def subscribe(self) -> queue.Queue[str]:
        q: queue.Queue[str] = queue.Queue(maxsize=200)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue[str]) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def publish(self, event_name: str, payload: dict[str, Any]) -> None:
        message = f"event: {event_name}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"
        with self._lock:
            dead: list[queue.Queue[str]] = []
            for q in self._subscribers:
                try:
                    q.put_nowait(message)
                except queue.Full:
                    dead.append(q)
            for q in dead:
                self._subscribers.remove(q)


def _setup_logger(name: str, log_file: Path, max_bytes: int, backup_count: int) -> logging.Logger:
    log_file.parent.mkdir(parents=True, exist_ok=True)
    lgr = logging.getLogger(name)
    lgr.setLevel(logging.INFO)
    lgr.handlers.clear()
    formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")

    fh = RotatingFileHandler(log_file, maxBytes=max_bytes, backupCount=backup_count, encoding="utf-8")
    fh.setFormatter(formatter)
    lgr.addHandler(fh)

    sh = logging.StreamHandler()
    sh.setFormatter(formatter)
    lgr.addHandler(sh)
    return lgr


def create_app(config_override: dict[str, Any] | None = None, base_dir: Path | None = None) -> Flask:
    """Application factory creating configured Flask server, DB, security, and risk engine."""
    is_vercel = bool(os.environ.get("VERCEL") or os.environ.get("VERCEL_ENV")) and base_dir is None
    root_dir = Path("/tmp/secmon") if is_vercel else (base_dir or BASE_DIR)
    cfg = load_config()
    if config_override:
        for section, values in config_override.items():
            if isinstance(values, dict) and isinstance(cfg.get(section), dict):
                cfg[section].update(values)
            else:
                cfg[section] = values

    server_cfg = cfg["server"]
    agent_cfg = cfg["agent"]
    logging_cfg = cfg["logging"]
    detection_cfg = cfg["detection"]

    if is_vercel:
        db_path = root_dir / "database.db"
        cert_path = root_dir / "certs/server.crt"
        key_path = root_dir / "certs/server.key"
        logs_dir = root_dir / "logs"
        reports_dir = root_dir / "reports"
        watch_dir = root_dir / "watched"
        quarantine_dir = root_dir / "quarantine"
    else:
        db_path = resolve_project_path(server_cfg["database_path"], root_dir)
        cert_path = resolve_project_path(server_cfg["cert_file"], root_dir)
        key_path = resolve_project_path(server_cfg["key_file"], root_dir)
        logs_dir = resolve_project_path(logging_cfg["logs_dir"], root_dir)
        reports_dir = resolve_project_path(logging_cfg["reports_dir"], root_dir)
        watch_dir = resolve_project_path(agent_cfg["watch_dir"], root_dir)
        quarantine_dir = resolve_project_path(agent_cfg.get("quarantine_dir", "quarantine"), root_dir)

    for folder in (logs_dir, reports_dir, watch_dir, quarantine_dir, cert_path.parent):
        folder.mkdir(parents=True, exist_ok=True)

    if is_vercel and not any(watch_dir.iterdir()):
        bundled_watch = BASE_DIR / "watched"
        if bundled_watch.exists():
            for sample in bundled_watch.iterdir():
                if sample.is_file():
                    shutil.copy2(sample, watch_dir / sample.name)

    app_logger = _setup_logger(
        "secmon.server",
        logs_dir / "server.log",
        int(logging_cfg.get("max_log_bytes", 5 * 1024 * 1024)),
        int(logging_cfg.get("backup_count", 5)),
    )
    audit_file_logger = _setup_logger(
        "secmon.audit",
        logs_dir / "audit.log",
        int(logging_cfg.get("max_log_bytes", 5 * 1024 * 1024)),
        int(logging_cfg.get("backup_count", 5)),
    )

    secret_key = get_or_create_secret("SECMON_SECRET_KEY", cert_path.parent / "flask_secret.key", required=is_vercel)
    agent_token = get_or_create_secret("SECMON_AGENT_TOKEN", cert_path.parent / "agent_token.key", required=is_vercel)

    if server_cfg.get("use_https", True) and not is_vercel:
        ensure_tls_certs(cert_path, key_path)

    engine = create_db_engine(db_path, os.environ.get("DATABASE_URL"), require_database_url=is_vercel)
    SessionLocal = init_database(engine)

    app = Flask(
        __name__,
        template_folder=str(BASE_DIR / "templates"),
        static_folder=str(BASE_DIR / "static"),
    )
    if is_vercel:
        from werkzeug.middleware.proxy_fix import ProxyFix

        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)  # type: ignore[method-assign]
    app.secret_key = secret_key
    app.config["TESTING"] = bool(cfg.get("testing", False))
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = bool(server_cfg.get("use_https", True) and not app.config["TESTING"])
    app.config["PERMANENT_SESSION_LIFETIME"] = dt.timedelta(minutes=int(server_cfg.get("session_timeout_minutes", 60)))
    app.config["MAX_CONTENT_LENGTH"] = int(detection_cfg.get("max_file_size_mb", 50)) * 1024 * 1024
    app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 3600

    broker = EventBroker()
    risk_engine = RiskEngine(detection_cfg)
    audit_lock = threading.Lock()
    state_lock = threading.Lock()
    sha_cache_lock = threading.Lock()
    sha256_cache: dict[str, tuple[int, int, str | None]] = {}

    def cached_sha256(fp: Path, st_mtime_ns: int, st_size: int) -> str | None:
        key = str(fp)
        with sha_cache_lock:
            hit = sha256_cache.get(key)
            if hit and hit[0] == st_mtime_ns and hit[1] == st_size:
                return hit[2]
        digest = compute_sha256(fp)
        with sha_cache_lock:
            sha256_cache[key] = (st_mtime_ns, st_size, digest)
        return digest

    def sha256_content(content: bytes) -> str:
        return hashlib.sha256(content).hexdigest()

    def inspect_magic_content(content: bytes, extension: str) -> tuple[bool, str | None]:
        ext = extension.lower()
        if ext not in {".txt", ".md", ".csv", ".json", ".log", ".pdf", ".png", ".jpg", ".jpeg", ".yaml", ".yml"}:
            return False, None
        header = content[:16]
        if not header:
            return False, None
        if header.startswith(b"MZ"):
            return True, f"Windows executable content is disguised as {ext}"
        if header.startswith(b"\x7fELF"):
            return True, f"Linux executable content is disguised as {ext}"
        if header.startswith(b"#!") and ext in {".png", ".jpg", ".jpeg", ".pdf", ".csv", ".json"}:
            return True, f"Script content is disguised as {ext}"
        if ext == ".pdf" and not header.startswith(b"%PDF"):
            return True, "PDF signature does not match its extension"
        if ext == ".png" and not header.startswith(b"\x89PNG\r\n\x1a\n"):
            return True, "PNG signature does not match its extension"
        return False, None

    app.extensions["secmon"] = {
        "config": cfg,
        "root_dir": root_dir,
        "watch_dir": watch_dir,
        "quarantine_dir": quarantine_dir,
        "logs_dir": logs_dir,
        "reports_dir": reports_dir,
        "cert_path": cert_path,
        "key_path": key_path,
        "agent_token": agent_token,
        "SessionLocal": SessionLocal,
        "broker": broker,
        "risk_engine": risk_engine,
        "audit_lock": audit_lock,
        "state_lock": state_lock,
    }

    def get_client_ip() -> str:
        forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        return forwarded or request.remote_addr or "127.0.0.1"

    def append_audit(
        db,
        *,
        actor_username: str,
        actor_role: str,
        action: str,
        target: str = "",
        status: str = "SUCCESS",
        details: str = "",
        ip_address: str | None = None,
        commit: bool = True,
    ) -> AuditLog:
        ip = ip_address or (get_client_ip() if request else "127.0.0.1")
        with audit_lock:
            last_row = db.scalar(select(AuditLog).order_by(AuditLog.id.desc()).limit(1))
            prev_hash = last_row.entry_hash if last_row else "GENESIS"
            ts = utc_now().replace(microsecond=0)
            ts_iso = ts.isoformat()
            entry_hash = compute_audit_entry_hash(
                prev_hash=prev_hash,
                timestamp_iso=ts_iso,
                actor_username=actor_username,
                actor_role=actor_role,
                ip_address=ip,
                action=action,
                target=target,
                status=status,
                details=details,
            )
            row = AuditLog(
                timestamp=ts,
                actor_username=actor_username,
                actor_role=actor_role,
                ip_address=ip,
                action=action,
                target=target,
                status=status,
                details=details,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
            )
            db.add(row)
            if commit:
                db.commit()
                db.refresh(row)

        audit_file_logger.info(
            "actor=%s role=%s ip=%s action=%s target=%s status=%s hash=%s details=%s",
            actor_username,
            actor_role,
            ip,
            action,
            target,
            status,
            entry_hash[:12],
            details,
        )
        return row

    def verify_audit_chain_rows(db) -> dict[str, Any]:
        rows = db.scalars(select(AuditLog).order_by(AuditLog.id.asc())).all()
        expected_prev = "GENESIS"
        broken_ids: list[int] = []
        for row in rows:
            ts_iso = row.timestamp.isoformat() if row.timestamp else ""
            recomputed = compute_audit_entry_hash(
                prev_hash=expected_prev,
                timestamp_iso=ts_iso,
                actor_username=row.actor_username,
                actor_role=row.actor_role,
                ip_address=row.ip_address,
                action=row.action,
                target=row.target,
                status=row.status,
                details=row.details,
            )
            if row.prev_hash != expected_prev or row.entry_hash != recomputed:
                broken_ids.append(row.id)
            expected_prev = row.entry_hash
        return {
            "valid": len(broken_ids) == 0,
            "total_entries": len(rows),
            "broken_ids": broken_ids,
            "head_hash": expected_prev,
        }

    def get_enabled_rules_map(db) -> dict[str, bool]:
        rules = db.scalars(select(DetectionRule)).all()
        return {r.rule_code: bool(r.enabled) for r in rules}

    def is_any_agent_online(db) -> bool:
        cutoff = utc_now() - dt.timedelta(seconds=45)
        count = db.scalar(select(func.count(AgentNode.id)).where(AgentNode.last_seen >= cutoff))
        return bool(count and count > 0)

    def seed_initial_data() -> None:
        with SessionLocal() as db:
            user_count = db.scalar(select(func.count(User.id))) or 0
            if user_count == 0:
                seed_accounts = [
                    (
                        os.environ.get("SECMON_ADMIN_USER", "admin"),
                        os.environ.get("SECMON_ADMIN_PASSWORD", "1234"),
                        "Системийн Админ",
                        "admin@secfileguard.local",
                        "admin",
                    ),
                    (
                        os.environ.get("SECMON_ANALYST_USER", "analyst"),
                        os.environ.get("SECMON_ANALYST_PASSWORD", "1234"),
                        "Аюулгүй Байдлын Шинжээч",
                        "analyst@secfileguard.local",
                        "analyst",
                    ),
                    (
                        os.environ.get("SECMON_VIEWER_USER", "viewer"),
                        os.environ.get("SECMON_VIEWER_PASSWORD", "1234"),
                        "Хяналтын Ажиглагч",
                        "viewer@secfileguard.local",
                        "viewer",
                    ),
                ]
                for uname, pw, fname, email, role in seed_accounts:
                    db.add(
                        User(
                            username=uname,
                            full_name=fname,
                            email=email,
                            password_hash=hash_password(pw),
                            role=role,
                            is_active=True,
                        )
                    )
                db.commit()
                app_logger.info("Анхны RBAC хэрэглэгчид (admin, analyst, viewer) үүсгэгдлээ.")

            if is_vercel:
                for fp in sorted(watch_dir.rglob("*")):
                    if not fp.is_file():
                        continue
                    rel = normalize_relative_path(str(fp.relative_to(watch_dir)))
                    content = fp.read_bytes()
                    digest = sha256_content(content)
                    baseline = db.scalar(select(FileBaseline).where(FileBaseline.relative_path == rel))
                    if baseline and baseline.sha256_hash and baseline.sha256_hash != digest:
                        continue
                    stored = db.scalar(select(ManagedFile).where(ManagedFile.relative_path == rel))
                    if not stored:
                        db.add(
                            ManagedFile(
                                relative_path=rel,
                                content=content,
                                file_size=len(content),
                                sha256_hash=digest,
                                updated_by="serverless_migration",
                            )
                        )
                db.flush()

            # Seed sample monitored files if watched_dir is completely empty
            if not any(watch_dir.iterdir()):
                samples = {
                    "system_policy.txt": (
                        "SecFileGuard Security Policy v1.0\n"
                        "All critical configuration files are monitored via SHA-256 baseline.\n"
                    ),
                    "network_inventory.json": json.dumps(
                        {"gateway": "192.168.1.1", "firewall": "enabled", "vlan_iot": 20},
                        indent=2,
                        ensure_ascii=False,
                    ),
                    "service_config.yaml": "service: secfileguard\ntls: enabled\naudit_chain: sha256\n",
                }
                for rel_name, content in samples.items():
                    fp = watch_dir / rel_name
                    fp.write_text(content, encoding="utf-8")

            # Seed initial baselines for files present on first boot if baseline table is empty
            baseline_count = db.scalar(select(func.count(FileBaseline.id))) or 0
            if baseline_count == 0:
                for p in sorted(watch_dir.rglob("*")):
                    if p.is_file():
                        rel = normalize_relative_path(str(p.relative_to(watch_dir)))
                        digest = compute_sha256(p)
                        db.add(
                            FileBaseline(
                                relative_path=rel,
                                sha256_hash=digest,
                                file_size=p.stat().st_size,
                                extension=p.suffix.lower(),
                                status="MATCHED",
                                approved_by="system_init",
                                last_verified_at=utc_now(),
                            )
                        )
                db.commit()
                append_audit(
                    db,
                    actor_username="system",
                    actor_role="system",
                    action="SYSTEM_BOOTSTRAP",
                    target="database.db",
                    details="Системийн анхны өгөгдөл, дүрэм ба суурь файлын бүртгэл үүссэн.",
                    ip_address="127.0.0.1",
                )

    seed_initial_data()

    def process_file_event_payload(db, payload: dict[str, Any]) -> dict[str, Any]:
        agent_id = str(payload.get("agent_id", "local-server"))[:64]
        event_type = str(payload.get("event_type", "modified"))[:32]
        rel_path = normalize_relative_path(str(payload.get("relative_path", "")))
        dest_path_raw = payload.get("dest_path")
        dest_path = normalize_relative_path(str(dest_path_raw)) if dest_path_raw else None
        sha_before = payload.get("sha256_before")
        sha_after = payload.get("sha256_after")
        file_size = int(payload.get("file_size", 0) or 0)
        ext = Path(rel_path).suffix.lower()
        magic_suspicious = bool(payload.get("magic_suspicious", False))
        magic_reason = payload.get("magic_reason")

        baseline = db.scalar(select(FileBaseline).where(FileBaseline.relative_path == rel_path))
        baseline_hash = baseline.sha256_hash if baseline else None
        baseline_status = baseline.status if baseline else None
        if not sha_before and baseline_hash:
            sha_before = baseline_hash

        enabled_rules = get_enabled_rules_map(db)
        evaluation = risk_engine.evaluate(
            agent_id=agent_id,
            event_type=event_type,
            relative_path=rel_path,
            sha256_after=sha_after,
            file_size=file_size,
            baseline_hash=baseline_hash,
            baseline_status=baseline_status,
            magic_suspicious=magic_suspicious,
            magic_reason=magic_reason,
            enabled_rules=enabled_rules,
        )

        # Update baseline status to reflect observed state without silently overwriting approved hash
        if baseline:
            if baseline.sha256_hash:
                if event_type in {"deleted", "moved"}:
                    baseline.status = "MISSING"
                elif sha_after and sha_after != baseline.sha256_hash:
                    baseline.status = "MODIFIED"
                elif sha_after and sha_after == baseline.sha256_hash:
                    baseline.status = "MATCHED"
            else:
                if event_type in {"deleted", "moved"}:
                    baseline.status = "DELETED"
                elif event_type in {"created", "modified"}:
                    baseline.status = "UNTRACKED"
                    baseline.file_size = file_size
            baseline.last_verified_at = utc_now()
        elif event_type in {"created", "modified"}:
            db.add(
                FileBaseline(
                    relative_path=rel_path,
                    sha256_hash=None,
                    file_size=file_size,
                    extension=ext,
                    status="UNTRACKED",
                    approved_by="unapproved",
                    last_verified_at=utc_now(),
                )
            )

        ev = FileEvent(
            timestamp=utc_now(),
            agent_id=agent_id,
            event_type=event_type,
            relative_path=rel_path,
            dest_path=dest_path,
            sha256_before=sha_before,
            sha256_after=sha_after,
            file_size=file_size,
            extension=ext,
            risk_level=evaluation.risk_level,
            risk_score=evaluation.risk_score,
            reasons_json=json.dumps(evaluation.reasons, ensure_ascii=False),
            details="; ".join(evaluation.reasons),
        )
        db.add(ev)
        db.flush()

        created_alerts: list[dict[str, Any]] = []
        for cand in evaluation.alerts:
            alert = SecurityAlert(
                event_id=ev.id,
                agent_id=agent_id,
                relative_path=rel_path,
                title=cand.title[:255],
                description=cand.description,
                severity=cand.severity,
                risk_score=cand.risk_score,
                rule_code=cand.rule_code,
                status="OPEN",
            )
            db.add(alert)
            db.flush()
            created_alerts.append(alert.to_dict())

        # Optional auto-quarantine if configured for CRITICAL alerts
        if (
            cfg["detection"].get("auto_quarantine_critical", False)
            and evaluation.risk_level == "CRITICAL"
            and event_type in {"created", "modified"}
        ):
            try:
                target_file = safe_resolve_under(watch_dir, rel_path)
                if is_vercel:
                    stored = db.scalar(
                        select(ManagedFile).where(
                            ManagedFile.relative_path == rel_path,
                            ManagedFile.quarantine_name.is_(None),
                        )
                    )
                    if stored:
                        quarantine_name = f"{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%d%H%M%S%f')}__{rel_path.replace('/', '__')}.quar"
                        stored.quarantine_name = quarantine_name
                        stored.updated_at = utc_now()
                        if baseline:
                            baseline.status = "QUARANTINED"
                        append_audit(
                            db,
                            actor_username="risk_engine",
                            actor_role="system",
                            action="AUTO_QUARANTINE",
                            target=rel_path,
                            details=f"CRITICAL alert quarantined the file as {quarantine_name}.",
                        )
                elif target_file.exists() and target_file.is_file():
                    quarantine_name = f"{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%d%H%M%S')}_{target_file.name}.quar"
                    shutil.move(str(target_file), str(quarantine_dir / quarantine_name))
                    if baseline:
                        baseline.status = "QUARANTINED"
                    append_audit(
                        db,
                        actor_username="risk_engine",
                        actor_role="system",
                        action="AUTO_QUARANTINE",
                        target=rel_path,
                        details=f"CRITICAL эрсдлийн улмаас {quarantine_name} болгон тусгаарлав.",
                    )
            except Exception as exc:  # pragma: no cover
                app_logger.error("Auto-quarantine failed for %s: %s", rel_path, exc)

        db.commit()
        db.refresh(ev)

        ev_dict = ev.to_dict()
        app_logger.info(
            "EVENT id=%s agent=%s type=%s path=%s risk=%s(%s)",
            ev.id,
            agent_id,
            event_type,
            rel_path,
            ev.risk_level,
            ev.risk_score,
        )
        broker.publish("file_event", ev_dict)
        for al in created_alerts:
            broker.publish("security_alert", al)

        return {"event": ev_dict, "alerts": created_alerts}

    def record_file_access(
        actor_username: str,
        actor_role: str,
        rel_path: str,
        action: str,
        target: Path | None = None,
        file_size: int | None = None,
    ) -> None:
        """Record a successful user read and feed it into the risk and alert pipeline."""
        norm_path = normalize_relative_path(rel_path)
        size = target.stat().st_size if target is not None else int(file_size or 0)
        verb = "уншсан" if action == "FILE_READ" else "татсан"
        with SessionLocal() as db:
            append_audit(
                db,
                actor_username=actor_username,
                actor_role=actor_role,
                action=action,
                target=norm_path,
                details=f"Файл {verb} ({size} bytes).",
            )
            process_file_event_payload(
                db,
                {
                    "agent_id": f"web-user:{actor_username}"[:64],
                    "event_type": "accessed",
                    "relative_path": norm_path,
                    "file_size": size,
                },
            )

    def record_file_access_failure(
        actor_username: str,
        actor_role: str,
        requested_path: str,
        action: str,
        status: str,
        reason: str,
        *,
        suspicious: bool = False,
    ) -> None:
        """Audit denied or missing-file reads and raise an alert for traversal attempts."""
        safe_target = str(requested_path)[:512]
        alert_dict: dict[str, Any] | None = None
        with SessionLocal() as db:
            append_audit(
                db,
                actor_username=actor_username,
                actor_role=actor_role,
                action=action,
                target=safe_target,
                status=status,
                details=reason[:1000],
            )
            if suspicious:
                alert = SecurityAlert(
                    agent_id=f"web-user:{actor_username}"[:64],
                    relative_path=safe_target,
                    title="Файл хянах хавтаснаас гадуур хандах оролдлого",
                    description=f"{actor_username} файлыг унших/татахдаа хориглосон зам ашиглав: {reason[:500]}",
                    severity="CRITICAL",
                    risk_score=98,
                    rule_code="RULE_PATH_TRAVERSAL",
                    status="OPEN",
                )
                db.add(alert)
                db.commit()
                db.refresh(alert)
                alert_dict = alert.to_dict()
        if alert_dict:
            broker.publish("security_alert", alert_dict)

    def run_disk_integrity_scan(db, actor_username: str) -> dict[str, Any]:
        """Scan watched directory directly and compare every file against FileBaseline."""
        if is_vercel:
            managed_files = db.scalars(
                select(ManagedFile).where(ManagedFile.quarantine_name.is_(None))
            ).all()
            baseline_map = {
                b.relative_path: b for b in db.scalars(select(FileBaseline)).all()
            }
            matched = 0
            modified = 0
            untracked = 0
            alerts_raised = 0
            active_paths = {stored.relative_path for stored in managed_files}

            for stored in managed_files:
                rel = stored.relative_path
                content = bytes(stored.content)
                digest = sha256_content(content)
                stored.sha256_hash = digest
                stored.file_size = len(content)
                size = len(content)
                magic_bad, magic_msg = inspect_magic_content(content, Path(rel).suffix.lower())
                baseline = baseline_map.get(rel)
                if baseline and baseline.status == "QUARANTINED":
                    continue
                if baseline and baseline.sha256_hash:
                    if digest != baseline.sha256_hash:
                        result = process_file_event_payload(
                            db,
                            {
                                "agent_id": "integrity-scanner",
                                "event_type": "integrity_scan",
                                "relative_path": rel,
                                "sha256_before": baseline.sha256_hash,
                                "sha256_after": digest,
                                "file_size": size,
                                "magic_suspicious": magic_bad,
                                "magic_reason": magic_msg,
                            },
                        )
                        alerts_raised += len(result["alerts"])
                        modified += 1
                    else:
                        baseline.status = "MATCHED"
                        baseline.file_size = size
                        baseline.last_verified_at = utc_now()
                        matched += 1
                elif baseline:
                    baseline.status = "UNTRACKED"
                    baseline.file_size = size
                    baseline.last_verified_at = utc_now()
                    untracked += 1
                else:
                    result = process_file_event_payload(
                        db,
                        {
                            "agent_id": "integrity-scanner",
                            "event_type": "created",
                            "relative_path": rel,
                            "sha256_after": digest,
                            "file_size": size,
                            "magic_suspicious": magic_bad,
                            "magic_reason": magic_msg,
                        },
                    )
                    alerts_raised += len(result["alerts"])
                    untracked += 1

            web_file_audit_rows = db.execute(
                select(AuditLog.target, AuditLog.action)
                .where(
                    AuditLog.action.in_(
                        ["FILE_CREATE", "FILE_MODIFY", "FILE_UPLOAD", "FILE_DELETE", "FILE_QUARANTINE", "FILE_RESTORE"]
                    )
                )
                .order_by(AuditLog.id.asc())
            ).all()
            latest_web_file_actions: dict[str, str] = {}
            for target, action in web_file_audit_rows:
                if target:
                    latest_web_file_actions[target] = action
            missing = sum(
                1
                for rel in latest_web_file_actions.keys() - active_paths
                if latest_web_file_actions[rel] != "FILE_DELETE"
                and rel in baseline_map
                and baseline_map[rel].status not in {"DELETED", "QUARANTINED"}
            )
            db.commit()
            summary = {
                "scanned_files": len(managed_files),
                "matched": matched,
                "modified": modified,
                "missing": missing,
                "untracked": untracked,
                "alerts_raised": alerts_raised,
            }
            append_audit(
                db,
                actor_username=actor_username,
                actor_role=g.current_user.role if getattr(g, "current_user", None) else "system",
                action="INTEGRITY_SCAN",
                target="managed_files/",
                details=json.dumps(summary, ensure_ascii=False),
            )
            return summary

        disk_files: dict[str, Path] = {}
        for item in sorted(watch_dir.rglob("*")):
            if item.is_file():
                rel = normalize_relative_path(str(item.relative_to(watch_dir)))
                disk_files[rel] = item

        baselines = db.scalars(select(FileBaseline)).all()
        baseline_map = {b.relative_path: b for b in baselines}

        matched = 0
        modified = 0
        missing = 0
        untracked = 0
        alerts_raised = 0

        for rel, b in baseline_map.items():
            if b.status == "QUARANTINED":
                continue
            if rel not in disk_files:
                if b.status != "MISSING":
                    res = process_file_event_payload(
                        db,
                        {
                            "agent_id": "integrity-scanner",
                            "event_type": "deleted",
                            "relative_path": rel,
                            "sha256_before": b.sha256_hash,
                            "sha256_after": None,
                            "file_size": 0,
                        },
                    )
                    alerts_raised += len(res["alerts"])
                missing += 1
            else:
                fp = disk_files[rel]
                digest = compute_sha256(fp)
                size = fp.stat().st_size
                magic_bad, magic_msg = inspect_magic_bytes(fp)
                if b.sha256_hash and digest != b.sha256_hash:
                    res = process_file_event_payload(
                        db,
                        {
                            "agent_id": "integrity-scanner",
                            "event_type": "integrity_scan",
                            "relative_path": rel,
                            "sha256_before": b.sha256_hash,
                            "sha256_after": digest,
                            "file_size": size,
                            "magic_suspicious": magic_bad,
                            "magic_reason": magic_msg,
                        },
                    )
                    alerts_raised += len(res["alerts"])
                    modified += 1
                elif b.sha256_hash:
                    b.status = "MATCHED"
                    b.file_size = size
                    b.last_verified_at = utc_now()
                    matched += 1
                else:
                    untracked += 1

        for rel, fp in disk_files.items():
            if rel not in baseline_map:
                digest = compute_sha256(fp)
                magic_bad, magic_msg = inspect_magic_bytes(fp)
                res = process_file_event_payload(
                    db,
                    {
                        "agent_id": "integrity-scanner",
                        "event_type": "created",
                        "relative_path": rel,
                        "sha256_after": digest,
                        "file_size": fp.stat().st_size,
                        "magic_suspicious": magic_bad,
                        "magic_reason": magic_msg,
                    },
                )
                alerts_raised += len(res["alerts"])
                untracked += 1

        db.commit()
        summary = {
            "scanned_files": len(disk_files),
            "matched": matched,
            "modified": modified,
            "missing": missing,
            "untracked": untracked,
            "alerts_raised": alerts_raised,
        }
        append_audit(
            db,
            actor_username=actor_username,
            actor_role=g.current_user.role if getattr(g, "current_user", None) else "system",
            action="INTEGRITY_SCAN",
            target="watched/",
            details=json.dumps(summary, ensure_ascii=False),
        )
        return summary

    # ----------------------- Request Lifecycle & Security Headers -----------------------
    @app.before_request
    def _load_session_user():
        g.current_user = None
        if request.path.startswith("/static/") or request.path == "/health":
            return
        uid = session.get("user_id")
        if uid is not None:
            with SessionLocal() as db:
                user = db.get(User, uid)
                if user and user.is_active:
                    g.current_user = user
                else:
                    session.clear()

        # CSRF check for browser-session mutating API calls (agent routes use HMAC/token)
        if (
            request.path.startswith("/api/")
            and not request.path.startswith("/api/agent/")
            and request.path != "/api/login"
            and request.method in {"POST", "PUT", "PATCH", "DELETE"}
        ):
            if g.current_user is not None:
                expected_csrf = session.get("csrf_token", "")
                provided_csrf = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
                if not expected_csrf or not provided_csrf or not secrets.compare_digest(expected_csrf, provided_csrf):
                    return jsonify({"error": "CSRF token буруу эсвэл дутуу байна."}), 403

    @app.after_request
    def _apply_security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "connect-src 'self';"
        )
        if request.is_secure:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

        if request.path.startswith("/static/") and resp.status_code == 200:
            resp.headers["Cache-Control"] = "public, max-age=3600"

        if (
            not is_vercel
            and resp.status_code == 200
            and not resp.direct_passthrough
            and not resp.is_streamed
            and "Content-Encoding" not in resp.headers
            and resp.mimetype in {"text/html", "text/css", "application/javascript", "application/json"}
            and "gzip" in request.headers.get("Accept-Encoding", "").lower()
        ):
            raw = resp.get_data()
            if len(raw) > 512:
                compressed = gzip.compress(raw, compresslevel=5)
                resp.set_data(compressed)
                resp.headers["Content-Encoding"] = "gzip"
                resp.headers["Vary"] = "Accept-Encoding"
                resp.headers["Content-Length"] = str(len(compressed))
        return resp

    def require_permission(permission: str) -> Callable:
        def decorator(fn: Callable) -> Callable:
            @functools.wraps(fn)
            def wrapper(*args, **kwargs):
                is_api = request.path.startswith("/api/")
                if g.current_user is None:
                    if is_api:
                        return jsonify({"error": "Нэвтрэх шаардлагатай."}), 401
                    return redirect(url_for("login_page"))
                if not has_permission(g.current_user.role, permission):
                    with SessionLocal() as db:
                        append_audit(
                            db,
                            actor_username=g.current_user.username,
                            actor_role=g.current_user.role,
                            action="RBAC_ACCESS_DENIED",
                            target=request.path,
                            status="DENIED",
                            details=f"Шаардлагатай эрх: {permission}",
                        )
                    if is_api:
                        return jsonify({"error": f"Танд энэ үйлдлийг хийх эрх байхгүй ({permission})."}), 403
                    abort(403)
                return fn(*args, **kwargs)

            return wrapper

        return decorator

    @app.context_processor
    def _inject_template_globals():
        return {
            "current_user": getattr(g, "current_user", None),
            "csrf_token": session.get("csrf_token", ""),
            "app_name": cfg.get("app_name", "SecFileGuard"),
            "is_serverless": is_vercel,
            "has_perm": lambda perm: bool(g.current_user and has_permission(g.current_user.role, perm)),
        }

    # ----------------------- Health & Auth Routes -----------------------
    @app.get("/health")
    def health():
        return jsonify({"status": "ok", "https": bool(server_cfg.get("use_https", True))})

    @app.route("/login", methods=["GET", "POST"])
    def login_page():
        if g.current_user is not None:
            return redirect(url_for("dashboard_page"))

        error_msg = None
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            ok, msg = _authenticate_user(username, password)
            if ok:
                return redirect(url_for("dashboard_page"))
            error_msg = msg
        return render_template("login.html", error=error_msg)

    @app.post("/api/login")
    def api_login():
        data = request.get_json(silent=True) or {}
        username = str(data.get("username", "")).strip()
        password = str(data.get("password", ""))
        ok, msg = _authenticate_user(username, password)
        if not ok:
            return jsonify({"error": msg}), 401
        return jsonify({"status": "ok", "csrf_token": session.get("csrf_token")})

    def _authenticate_user(username: str, password: str) -> tuple[bool, str]:
        if not username or not password:
            return False, "Хэрэглэгчийн нэр болон нууц үг оруулна уу."
        with SessionLocal() as db:
            user = db.scalar(select(User).where(User.username == username))
            if not user:
                append_audit(
                    db,
                    actor_username=username,
                    actor_role="anonymous",
                    action="LOGIN_FAILED",
                    target="auth",
                    status="FAILED",
                    details="Бүртгэлгүй хэрэглэгч нэвтрэхийг оролдлоо.",
                )
                return False, "Нэвтрэх нэр эсвэл нууц үг буруу байна."

            if not user.is_active:
                append_audit(
                    db,
                    actor_username=user.username,
                    actor_role=user.role,
                    action="LOGIN_DISABLED",
                    target="auth",
                    status="DENIED",
                    details="Идэвхгүй хэрэглэгчийн хандалт.",
                )
                return False, "Энэ хэрэглэгчийн бүртгэл түр хаагдсан байна."

            now = utc_now()
            if user.locked_until and user.locked_until > now:
                remaining = int((user.locked_until - now).total_seconds() // 60) + 1
                return False, f"Олон буруу оролдлого хийсэн тул {remaining} минут түгжигдсэн байна."

            if not verify_password(password, user.password_hash):
                user.failed_attempts += 1
                max_fail = int(server_cfg.get("max_failed_logins", 5))
                if user.failed_attempts >= max_fail:
                    lock_mins = int(server_cfg.get("lockout_minutes", 10))
                    user.locked_until = now + dt.timedelta(minutes=lock_mins)
                    db.commit()
                    append_audit(
                        db,
                        actor_username=user.username,
                        actor_role=user.role,
                        action="ACCOUNT_LOCKED",
                        target=user.username,
                        status="FAILED",
                        details=f"{max_fail} удаа буруу нууц үг оруулсан тул {lock_mins} минут түгжигдлээ.",
                    )
                    db.add(
                        SecurityAlert(
                            agent_id="auth-monitor",
                            relative_path=f"user:{user.username}",
                            title=f"Хэрэглэгч түгжигдлээ (Brute-Force сэжиг): {user.username}",
                            description=f"IP {get_client_ip()}-с {max_fail} удаа дараалан буруу нууц үгээр оролдсон.",
                            severity="HIGH",
                            risk_score=80,
                            rule_code="RULE_AUTH_BRUTEFORCE",
                            status="OPEN",
                        )
                    )
                    db.commit()
                    return False, "Олон удаа буруу нууц үг оруулсан тул бүртгэл түр түгжигдлээ."

                db.commit()
                append_audit(
                    db,
                    actor_username=user.username,
                    actor_role=user.role,
                    action="LOGIN_FAILED",
                    target="auth",
                    status="FAILED",
                    details=f"Буруу нууц үг ({user.failed_attempts}/{max_fail}).",
                )
                return False, "Нэвтрэх нэр эсвэл нууц үг буруу байна."

            user.failed_attempts = 0
            user.locked_until = None
            user.last_login = now

            session.clear()
            session.permanent = True
            session["user_id"] = user.id
            session["csrf_token"] = secrets.token_hex(32)

            append_audit(
                db,
                commit=False,
                actor_username=user.username,
                actor_role=user.role,
                action="LOGIN_SUCCESS",
                target="auth",
                status="SUCCESS",
                details="Амжилттай нэвтэрлээ.",
            )
            db.commit()
            return True, "OK"

    @app.route("/logout", methods=["GET", "POST"])
    def logout_page():
        if g.current_user:
            with SessionLocal() as db:
                append_audit(
                    db,
                    actor_username=g.current_user.username,
                    actor_role=g.current_user.role,
                    action="LOGOUT",
                    target="auth",
                    details="Системээс гарлаа.",
                )
        session.clear()
        return redirect(url_for("login_page"))

    # ----------------------- Shared Fast Data Builders -----------------------
    def build_dashboard_summary() -> dict[str, Any]:
        with SessionLocal() as db:
            total_events = db.scalar(select(func.count(FileEvent.id))) or 0
            open_alerts = db.scalar(select(func.count(SecurityAlert.id)).where(SecurityAlert.status == "OPEN")) or 0
            critical_alerts = (
                db.scalar(
                    select(func.count(SecurityAlert.id)).where(
                        SecurityAlert.status.in_(["OPEN", "INVESTIGATING"]),
                        SecurityAlert.severity.in_(["CRITICAL", "HIGH"]),
                    )
                )
                or 0
            )
            baselines = db.scalars(select(FileBaseline)).all()
            if is_vercel:
                active_files = db.scalars(
                    select(ManagedFile).where(ManagedFile.quarantine_name.is_(None))
                ).all()
                active_paths = {stored.relative_path for stored in active_files}
                total_files = len(active_files)
                matched_files = len(
                    [b for b in baselines if b.relative_path in active_paths and b.status == "MATCHED"]
                )
            else:
                total_files = len([b for b in baselines if b.status not in {"QUARANTINED", "DELETED"}])
                matched_files = len([b for b in baselines if b.status == "MATCHED"])
            compliance_pct = round((matched_files / total_files) * 100, 1) if total_files else 100.0

            agents = [a.to_dict() for a in db.scalars(select(AgentNode).order_by(AgentNode.last_seen.desc())).all()]
            recent_events = [e.to_dict() for e in db.scalars(select(FileEvent).order_by(FileEvent.id.desc()).limit(15)).all()]
            recent_alerts = [
                a.to_dict() for a in db.scalars(select(SecurityAlert).order_by(SecurityAlert.id.desc()).limit(10)).all()
            ]

            sev_counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
            for row in db.execute(select(FileEvent.risk_level, func.count(FileEvent.id)).group_by(FileEvent.risk_level)):
                sev_counts[row[0]] = row[1]

            type_counts: dict[str, int] = {}
            for row in db.execute(select(FileEvent.event_type, func.count(FileEvent.id)).group_by(FileEvent.event_type)):
                type_counts[row[0]] = row[1]

            since = utc_now() - dt.timedelta(hours=12)
            timeline_rows = db.execute(
                select(FileEvent.timestamp, FileEvent.risk_level).where(FileEvent.timestamp >= since)
            ).all()
            buckets: dict[str, dict[str, int]] = {}
            for i in range(11, -1, -1):
                slot = (utc_now() - dt.timedelta(hours=i)).strftime("%H:00")
                buckets[slot] = {"total": 0, "high": 0}
            for ts_val, risk_val in timeline_rows:
                slot = ts_val.strftime("%H:00")
                if slot in buckets:
                    buckets[slot]["total"] += 1
                    if risk_val in {"HIGH", "CRITICAL"}:
                        buckets[slot]["high"] += 1

            return {
                "kpis": {
                    "total_files": total_files,
                    "matched_files": matched_files,
                    "compliance_pct": compliance_pct,
                    "total_events": total_events,
                    "open_alerts": open_alerts,
                    "critical_alerts": critical_alerts,
                    "online_agents": sum(1 for a in agents if a["status"] == "ONLINE"),
                },
                "severity_counts": sev_counts,
                "event_type_counts": type_counts,
                "timeline": [{"label": k, **v} for k, v in buckets.items()],
                "agents": agents,
                "recent_events": recent_events,
                "recent_alerts": recent_alerts,
            }

    def build_files_data() -> dict[str, Any]:
        with SessionLocal() as db:
            baselines = {b.relative_path: b for b in db.scalars(select(FileBaseline)).all()}
            items: list[dict[str, Any]] = []
            seen = set()

            if is_vercel:
                stored_files = db.scalars(select(ManagedFile).order_by(ManagedFile.relative_path.asc())).all()
                quarantined_paths = {stored.relative_path for stored in stored_files if stored.quarantine_name}
                for stored in stored_files:
                    if stored.quarantine_name:
                        continue
                    rel = stored.relative_path
                    seen.add(rel)
                    digest = stored.sha256_hash
                    baseline = baselines.get(rel)
                    if baseline and baseline.sha256_hash:
                        status = "MATCHED" if digest == baseline.sha256_hash else "MODIFIED"
                    elif baseline and baseline.status not in {"DELETED", "MISSING"}:
                        status = baseline.status
                    else:
                        status = "UNTRACKED"
                    items.append(
                        {
                            "relative_path": rel,
                            "file_size": stored.file_size,
                            "extension": Path(rel).suffix.lower(),
                            "current_sha256": digest,
                            "baseline_sha256": baseline.sha256_hash if baseline else None,
                            "status": status,
                            "approved_by": baseline.approved_by if baseline else stored.updated_by,
                            "modified_at": stored.updated_at.isoformat(timespec="seconds"),
                        }
                    )

                web_file_audit_rows = db.execute(
                    select(AuditLog.target, AuditLog.action)
                    .where(
                        AuditLog.action.in_(
                            ["FILE_CREATE", "FILE_MODIFY", "FILE_UPLOAD", "FILE_DELETE", "FILE_QUARANTINE", "FILE_RESTORE"]
                        )
                    )
                    .order_by(AuditLog.id.asc())
                ).all()
                latest_web_file_actions: dict[str, str] = {}
                for target, action in web_file_audit_rows:
                    if target:
                        latest_web_file_actions[target] = action
                for rel, baseline in baselines.items():
                    if rel in seen or (rel not in latest_web_file_actions and rel not in quarantined_paths):
                        continue
                    if latest_web_file_actions.get(rel) == "FILE_DELETE" and rel not in quarantined_paths:
                        continue
                    items.append(
                        {
                            "relative_path": rel,
                            "file_size": baseline.file_size,
                            "extension": baseline.extension,
                            "current_sha256": None,
                            "baseline_sha256": baseline.sha256_hash,
                            "status": "QUARANTINED" if rel in quarantined_paths else "MISSING",
                            "approved_by": baseline.approved_by,
                            "modified_at": baseline.updated_at.isoformat(timespec="seconds") if baseline.updated_at else "-",
                        }
                    )

                quarantined_files = [
                    {"filename": stored.quarantine_name, "size": stored.file_size}
                    for stored in stored_files
                    if stored.quarantine_name
                ]
                return {"files": items, "quarantine": quarantined_files}

            for fp in sorted(watch_dir.rglob("*")):
                if not fp.is_file():
                    continue
                rel = normalize_relative_path(str(fp.relative_to(watch_dir)))
                seen.add(rel)
                stat = fp.stat()
                sha = cached_sha256(fp, stat.st_mtime_ns, stat.st_size)
                b = baselines.get(rel)
                if b and b.sha256_hash:
                    status = "MATCHED" if sha == b.sha256_hash else "MODIFIED"
                elif b:
                    status = b.status
                else:
                    status = "UNTRACKED"
                items.append(
                    {
                        "relative_path": rel,
                        "file_size": stat.st_size,
                        "extension": fp.suffix.lower(),
                        "current_sha256": sha,
                        "baseline_sha256": b.sha256_hash if b else None,
                        "status": status,
                        "approved_by": b.approved_by if b else "-",
                        "modified_at": dt.datetime.fromtimestamp(stat.st_mtime).isoformat(timespec="seconds"),
                    }
                )

            for rel, b in baselines.items():
                if rel not in seen:
                    if b.status == "DELETED" and not b.sha256_hash:
                        continue
                    items.append(
                        {
                            "relative_path": rel,
                            "file_size": b.file_size,
                            "extension": b.extension,
                            "current_sha256": None,
                            "baseline_sha256": b.sha256_hash,
                            "status": b.status if b.status == "QUARANTINED" else "MISSING",
                            "approved_by": b.approved_by,
                            "modified_at": b.updated_at.isoformat(timespec="seconds") if b.updated_at else "-",
                        }
                    )

            quarantined_files = [
                {"filename": qf.name, "size": qf.stat().st_size}
                for qf in sorted(quarantine_dir.iterdir())
                if qf.is_file()
            ]
            return {"files": items, "quarantine": quarantined_files}

    def build_alerts_data(status_filter: str = "ALL", severity_filter: str = "ALL") -> dict[str, Any]:
        with SessionLocal() as db:
            stmt = select(SecurityAlert).order_by(SecurityAlert.id.desc()).limit(200)
            if status_filter and status_filter != "ALL":
                stmt = stmt.where(SecurityAlert.status == status_filter)
            if severity_filter and severity_filter != "ALL":
                stmt = stmt.where(SecurityAlert.severity == severity_filter)
            return {"alerts": [a.to_dict() for a in db.scalars(stmt).all()]}

    def build_events_data(risk_filter: str = "ALL", type_filter: str = "all", q: str = "", limit: int = 150) -> dict[str, Any]:
        with SessionLocal() as db:
            stmt = select(FileEvent).order_by(FileEvent.id.desc()).limit(limit)
            if risk_filter and risk_filter != "ALL":
                stmt = stmt.where(FileEvent.risk_level == risk_filter)
            if type_filter and type_filter != "all":
                stmt = stmt.where(FileEvent.event_type == type_filter)
            if q:
                stmt = stmt.where(FileEvent.relative_path.ilike(f"%{q}%"))
            events = [e.to_dict() for e in db.scalars(stmt).all()]
            if is_vercel:
                for event in events:
                    if event["agent_id"] == "integrity-scanner" and event["event_type"] == "deleted":
                        warning = "Vercel-ийн түр файл сангаас үүссэн хуучин scan; хэрэглэгч устгасан эсэх баталгаажаагүй."
                        event["details"] = f"{event['details']} — {warning}".strip(" —")
            return {"events": events}

    def build_reports_data() -> dict[str, Any]:
        with SessionLocal() as db:
            return {"reports": [r.to_dict() for r in db.scalars(select(ReportRecord).order_by(ReportRecord.id.desc())).all()]}

    # ----------------------- Web UI Pages -----------------------
    @app.get("/")
    @require_permission("view_dashboard")
    def dashboard_page():
        return render_template("dashboard.html", active_page="dashboard", initial_data=build_dashboard_summary())

    @app.get("/files")
    @require_permission("view_files")
    def files_page():
        return render_template("files.html", active_page="files", initial_data=build_files_data())

    @app.get("/alerts")
    @require_permission("view_alerts")
    def alerts_page():
        return render_template("alerts.html", active_page="alerts", initial_data=build_alerts_data())

    @app.get("/logs")
    @require_permission("view_events")
    def logs_page():
        return render_template("logs.html", active_page="logs", initial_data=build_events_data())

    @app.get("/rules")
    @require_permission("manage_rules")
    def rules_page():
        return render_template("rules.html", active_page="rules")

    @app.get("/users")
    @require_permission("manage_users")
    def users_page():
        return render_template("users.html", active_page="users")

    @app.get("/reports")
    @require_permission("view_reports")
    def reports_page():
        return render_template("reports.html", active_page="reports", initial_data=build_reports_data())

    # ----------------------- Real-Time SSE Stream -----------------------
    @app.get("/api/stream")
    @require_permission("view_dashboard")
    def sse_stream():
        sub_queue = broker.subscribe()

        def generate():
            try:
                yield "event: connected\ndata: {\"status\":\"live\"}\n\n"
                while True:
                    try:
                        msg = sub_queue.get(timeout=2)
                        yield msg
                    except queue.Empty:
                        yield ": keepalive\n\n"
            finally:
                broker.unsubscribe(sub_queue)

        return Response(
            stream_with_context(generate()),
            mimetype="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no", "Connection": "close"},
        )

    # ----------------------- Agent Ingestion REST API -----------------------
    def _authorize_agent() -> tuple[bool, bytes]:
        raw = request.get_data()
        ok = verify_agent_request(
            token_header=request.headers.get("X-Agent-Token", ""),
            sig_header=request.headers.get("X-Agent-Signature", ""),
            ts_header=request.headers.get("X-Agent-Timestamp", ""),
            body_bytes=raw,
            expected_token=agent_token,
        )
        return ok, raw

    @app.post("/api/agent/heartbeat")
    def agent_heartbeat():
        ok, raw = _authorize_agent()
        if not ok:
            return jsonify({"error": "Agent баталгаажуулалт амжилтгүй."}), 401
        data = json.loads(raw.decode("utf-8") or "{}")
        aid = str(data.get("agent_id", "agent-local-01"))[:64]

        with SessionLocal() as db:
            node = db.scalar(select(AgentNode).where(AgentNode.agent_id == aid))
            if not node:
                node = AgentNode(agent_id=aid)
                db.add(node)
            node.hostname = str(data.get("hostname", ""))[:128]
            node.os_info = str(data.get("os_info", ""))[:128]
            node.python_version = str(data.get("python_version", ""))[:32]
            node.observer_backend = str(data.get("observer_backend", ""))[:64]
            node.watch_dir = str(data.get("watch_dir", "watched"))[:255]
            node.ip_address = get_client_ip()
            node.status = "ONLINE"
            node.queue_depth = int(data.get("queue_depth", 0) or 0)
            node.monitored_count = int(data.get("monitored_count", 0) or 0)
            node.last_seen = utc_now()
            db.commit()
            db.refresh(node)
            node_dict = node.to_dict()

        broker.publish("agent_heartbeat", node_dict)
        return jsonify({"status": "ok", "agent": node_dict})

    @app.post("/api/agent/events")
    def agent_events():
        ok, raw = _authorize_agent()
        if not ok:
            return jsonify({"error": "Agent баталгаажуулалт амжилтгүй."}), 401
        data = json.loads(raw.decode("utf-8") or "{}")
        events_list = data.get("events") if isinstance(data.get("events"), list) else [data]

        results = []
        with SessionLocal() as db:
            for item in events_list:
                if not item.get("relative_path"):
                    continue
                results.append(process_file_event_payload(db, item))
        return jsonify({"status": "ok", "processed": len(results), "results": results}), 201

    @app.post("/api/agent/sync")
    def agent_sync():
        ok, raw = _authorize_agent()
        if not ok:
            return jsonify({"error": "Agent баталгаажуулалт амжилтгүй."}), 401
        data = json.loads(raw.decode("utf-8") or "{}")
        files = data.get("files", [])
        aid = str(data.get("agent_id", "agent-local-01"))[:64]

        with SessionLocal() as db:
            baseline_map = {b.relative_path: b for b in db.scalars(select(FileBaseline)).all()}
            managed_paths = (
                set(db.scalars(select(ManagedFile.relative_path)).all()) if is_vercel else set()
            )
            seen_paths = set()
            for f in files:
                rel = normalize_relative_path(str(f.get("relative_path", "")))
                if not rel:
                    continue
                if rel in managed_paths:
                    continue
                seen_paths.add(rel)
                sha = f.get("sha256_hash")
                size = int(f.get("file_size", 0) or 0)
                if rel in baseline_map:
                    b = baseline_map[rel]
                    if b.status == "QUARANTINED":
                        continue
                    if b.sha256_hash and sha and sha != b.sha256_hash and b.status != "MODIFIED":
                        process_file_event_payload(
                            db,
                            {
                                "agent_id": aid,
                                "event_type": "integrity_scan",
                                "relative_path": rel,
                                "sha256_before": b.sha256_hash,
                                "sha256_after": sha,
                                "file_size": size,
                                "magic_suspicious": bool(f.get("magic_suspicious", False)),
                                "magic_reason": f.get("magic_reason"),
                            },
                        )
                    elif b.sha256_hash and sha == b.sha256_hash:
                        b.status = "MATCHED"
                        b.last_verified_at = utc_now()
                else:
                    process_file_event_payload(
                        db,
                        {
                            "agent_id": aid,
                            "event_type": "created",
                            "relative_path": rel,
                            "sha256_after": sha,
                            "file_size": size,
                            "magic_suspicious": bool(f.get("magic_suspicious", False)),
                            "magic_reason": f.get("magic_reason"),
                        },
                    )
            for rel, b in baseline_map.items():
                if rel in managed_paths:
                    continue
                if rel not in seen_paths and b.status not in {"MISSING", "QUARANTINED", "DELETED"}:
                    process_file_event_payload(
                        db,
                        {
                            "agent_id": aid,
                            "event_type": "deleted",
                            "relative_path": rel,
                            "sha256_before": b.sha256_hash,
                            "sha256_after": None,
                            "file_size": 0,
                        },
                    )
            db.commit()
        return jsonify({"status": "ok", "synced": len(files)})

    # ----------------------- Dashboard & Stats API -----------------------
    @app.get("/api/dashboard/summary")
    @require_permission("view_dashboard")
    def dashboard_summary():
        return jsonify(build_dashboard_summary())

    # ----------------------- File Management & Baseline API -----------------------
    @app.get("/api/files")
    @require_permission("view_files")
    def list_files():
        return jsonify(build_files_data())

    def _extract_docx_preview(file_source: Path | bytes) -> str:
        source = io.BytesIO(file_source) if isinstance(file_source, bytes) else file_source
        with zipfile.ZipFile(source) as zf:
            if "word/document.xml" not in zf.namelist():
                return "[DOCX дотор word/document.xml олдсонгүй]"
            root = ET.fromstring(zf.read("word/document.xml"))
            lines: list[str] = []
            for p in root.iter("{http://schemas.openxmlformats.org/wordprocessingml/2006/main}p"):
                parts = [t.text for t in p.iter("{http://schemas.openxmlformats.org/wordprocessingml/2006/main}t") if t.text]
                if parts:
                    lines.append("".join(parts))
            return "\n".join(lines) if lines else "[Хоосон DOCX баримт]"

    @app.get("/api/files/content")
    @require_permission("view_files")
    def read_file_content():
        rel_path = request.args.get("path", "")
        try:
            target = safe_resolve_under(watch_dir, rel_path)
        except ValueError as exc:
            record_file_access_failure(
                g.current_user.username,
                g.current_user.role,
                rel_path,
                "PATH_TRAVERSAL_BLOCKED",
                "DENIED",
                str(exc),
                suspicious=True,
            )
            return jsonify({"error": str(exc)}), 400
        norm_rel = normalize_relative_path(rel_path)
        raw: bytes | None = None
        if is_vercel:
            with SessionLocal() as db:
                stored = db.scalar(
                    select(ManagedFile).where(
                        ManagedFile.relative_path == norm_rel,
                        ManagedFile.quarantine_name.is_(None),
                    )
                )
                raw = bytes(stored.content) if stored else None
            if raw is None:
                record_file_access_failure(
                    g.current_user.username,
                    g.current_user.role,
                    rel_path,
                    "FILE_READ_NOT_FOUND",
                    "NOT_FOUND",
                    "Файл олдсонгүй.",
                )
                return jsonify({"error": "Файл олдсонгүй."}), 404
            file_size = len(raw)
            digest = sha256_content(raw)
            record_file_access(
                g.current_user.username,
                g.current_user.role,
                norm_rel,
                "FILE_READ",
                file_size=file_size,
            )
        elif not target.exists() or not target.is_file():
            record_file_access_failure(
                g.current_user.username,
                g.current_user.role,
                rel_path,
                "FILE_READ_NOT_FOUND",
                "NOT_FOUND",
                "Файл олдсонгүй.",
            )
            return jsonify({"error": "Файл олдсонгүй."}), 404
        else:
            stat = target.stat()
            file_size = stat.st_size
            digest = cached_sha256(target, stat.st_mtime_ns, stat.st_size)
            record_file_access(g.current_user.username, g.current_user.role, norm_rel, "FILE_READ", target)

        ext = Path(norm_rel).suffix.lower()

        if ext == ".docx":
            try:
                preview = _extract_docx_preview(raw if raw is not None else target)
            except Exception as exc:
                preview = f"[DOCX уншихад алдаа гарлаа: {exc}]"
            return jsonify(
                {
                    "relative_path": norm_rel,
                    "content": preview,
                    "is_binary": True,
                    "editable": False,
                    "preview_type": "docx",
                    "file_size": file_size,
                    "sha256": digest,
                }
            )

        if file_size > 512 * 1024:
            return jsonify(
                {
                    "relative_path": norm_rel,
                    "content": f"[Том файл: {file_size} bytes — вэб редактороор засах боломжгүй. Татаж харна уу.]",
                    "is_binary": True,
                    "editable": False,
                    "preview_type": "large",
                    "file_size": file_size,
                    "sha256": digest,
                }
            )

        raw = raw if raw is not None else target.read_bytes()
        binary_exts = {".pdf", ".xlsx", ".xls", ".pptx", ".zip", ".png", ".jpg", ".jpeg", ".exe", ".dll", ".bin"}
        is_bin = ext in binary_exts or b"\x00" in raw
        if not is_bin:
            try:
                text = raw.decode("utf-8")
                return jsonify(
                    {
                        "relative_path": norm_rel,
                        "content": text,
                        "is_binary": False,
                        "editable": True,
                        "preview_type": "text",
                        "file_size": file_size,
                        "sha256": digest,
                    }
                )
            except UnicodeDecodeError:
                is_bin = True

        hex_head = " ".join(f"{b:02X}" for b in raw[:64])
        preview_msg = (
            f"[Бинар файл ({ext or 'binary'}) — вэб редактороор шууд засах боломжгүй]\n"
            f"Хэмжээ: {file_size} bytes\n"
            f"SHA-256: {digest}\n"
            f"Эхний 64 байт (HEX):\n{hex_head}"
        )
        return jsonify(
            {
                "relative_path": norm_rel,
                "content": preview_msg,
                "is_binary": True,
                "editable": False,
                "preview_type": "binary",
                "file_size": file_size,
                "sha256": digest,
            }
        )

    @app.get("/api/files/download")
    @require_permission("view_files")
    def download_managed_file():
        rel_path = request.args.get("path", "")
        try:
            target = safe_resolve_under(watch_dir, rel_path)
        except ValueError as exc:
            record_file_access_failure(
                g.current_user.username,
                g.current_user.role,
                rel_path,
                "PATH_TRAVERSAL_BLOCKED",
                "DENIED",
                str(exc),
                suspicious=True,
            )
            return jsonify({"error": str(exc)}), 400
        norm_rel = normalize_relative_path(rel_path)
        if is_vercel:
            with SessionLocal() as db:
                stored = db.scalar(
                    select(ManagedFile).where(
                        ManagedFile.relative_path == norm_rel,
                        ManagedFile.quarantine_name.is_(None),
                    )
                )
                content = bytes(stored.content) if stored else None
            if content is None:
                record_file_access_failure(
                    g.current_user.username,
                    g.current_user.role,
                    rel_path,
                    "FILE_DOWNLOAD_NOT_FOUND",
                    "NOT_FOUND",
                    "Татах файл олдсонгүй.",
                )
                return jsonify({"error": "Татах файл олдсонгүй."}), 404
            record_file_access(
                g.current_user.username,
                g.current_user.role,
                norm_rel,
                "FILE_DOWNLOAD",
                file_size=len(content),
            )
            return send_file(
                io.BytesIO(content),
                as_attachment=True,
                download_name=Path(norm_rel).name,
            )
        if not target.exists() or not target.is_file():
            record_file_access_failure(
                g.current_user.username,
                g.current_user.role,
                rel_path,
                "FILE_DOWNLOAD_NOT_FOUND",
                "NOT_FOUND",
                "Татах файл олдсонгүй.",
            )
            return jsonify({"error": "Файл олдсонгүй."}), 404
        record_file_access(g.current_user.username, g.current_user.role, norm_rel, "FILE_DOWNLOAD", target)
        return send_file(target, as_attachment=True, download_name=target.name)

    @app.post("/api/files/create")
    @require_permission("manage_files")
    def create_managed_file():
        data = request.get_json(silent=True) or {}
        rel_path = str(data.get("relative_path", "")).strip()
        content = str(data.get("content", ""))
        approve_baseline = bool(data.get("approve_baseline", False))
        try:
            target = safe_resolve_under(watch_dir, rel_path)
        except ValueError as exc:
            with SessionLocal() as db:
                append_audit(
                    db,
                    actor_username=g.current_user.username,
                    actor_role=g.current_user.role,
                    action="PATH_TRAVERSAL_BLOCKED",
                    target=rel_path,
                    status="DENIED",
                    details=str(exc),
                )
                db.add(
                    SecurityAlert(
                        agent_id="web-guard",
                        relative_path=rel_path[:512],
                        title="Path Traversal халдлагын оролдлого зогсоогдлоо",
                        description=f"{g.current_user.username} хэрэглэгчийн хүсэлт: {rel_path}",
                        severity="CRITICAL",
                        risk_score=98,
                        rule_code="RULE_PATH_TRAVERSAL",
                    )
                )
                db.commit()
            return jsonify({"error": str(exc)}), 400

        norm_rel = normalize_relative_path(str(target.relative_to(watch_dir)))
        if is_vercel:
            content_bytes = content.encode("utf-8")
            with SessionLocal() as db:
                stored = db.scalar(select(ManagedFile).where(ManagedFile.relative_path == norm_rel))
                existed = bool(stored and stored.quarantine_name is None)
                if stored is None:
                    stored = ManagedFile(
                        relative_path=norm_rel,
                        content=content_bytes,
                        file_size=len(content_bytes),
                        sha256_hash=sha_after,
                    )
                    db.add(stored)
                else:
                    stored.content = content_bytes
                    stored.file_size = len(content_bytes)
                    stored.sha256_hash = sha_after
                    stored.quarantine_name = None
                stored.updated_at = utc_now()
                stored.updated_by = g.current_user.username
                sha_after = sha256_content(content_bytes)
                sha_before = stored.sha256_hash if existed else None
                magic_bad, magic_msg = inspect_magic_content(content_bytes, Path(norm_rel).suffix.lower())

                if approve_baseline:
                    baseline = db.scalar(select(FileBaseline).where(FileBaseline.relative_path == norm_rel))
                    if not baseline:
                        baseline = FileBaseline(relative_path=norm_rel)
                        db.add(baseline)
                    baseline.sha256_hash = sha_after
                    baseline.file_size = len(content_bytes)
                    baseline.extension = Path(norm_rel).suffix.lower()
                    baseline.status = "MATCHED"
                    baseline.approved_by = g.current_user.username
                    baseline.updated_at = utc_now()
                    baseline.last_verified_at = utc_now()
                db.flush()

                append_audit(
                    db,
                    actor_username=g.current_user.username,
                    actor_role=g.current_user.role,
                    action="FILE_MODIFY" if existed else "FILE_CREATE",
                    target=norm_rel,
                    details=f"Вэб самбараас файл {'зассан' if existed else 'үүсгэсэн'} (baseline={approve_baseline}).",
                )
                process_file_event_payload(
                    db,
                    {
                        "agent_id": "web-console",
                        "event_type": "modified" if existed else "created",
                        "relative_path": norm_rel,
                        "sha256_before": sha_before,
                        "sha256_after": sha_after,
                        "file_size": len(content_bytes),
                        "magic_suspicious": magic_bad,
                        "magic_reason": magic_msg,
                    },
                )
            return jsonify({"status": "ok", "relative_path": norm_rel, "sha256": sha_after}), 201

        existed = target.exists()
        target.parent.mkdir(parents=True, exist_ok=True)
        sha_before = compute_sha256(target) if existed else None
        target.write_text(content, encoding="utf-8")
        sha_after = compute_sha256(target)
        magic_bad, magic_msg = inspect_magic_bytes(target)

        with SessionLocal() as db:
            if approve_baseline:
                b = db.scalar(select(FileBaseline).where(FileBaseline.relative_path == norm_rel))
                if not b:
                    b = FileBaseline(relative_path=norm_rel)
                    db.add(b)
                b.sha256_hash = sha_after
                b.file_size = target.stat().st_size
                b.extension = target.suffix.lower()
                b.status = "MATCHED"
                b.approved_by = g.current_user.username
                b.updated_at = utc_now()
                b.last_verified_at = utc_now()
                db.commit()

            append_audit(
                db,
                actor_username=g.current_user.username,
                actor_role=g.current_user.role,
                action="FILE_MODIFY" if existed else "FILE_CREATE",
                target=norm_rel,
                details=f"Веб самбараас файл {'зассан' if existed else 'үүсгэсэн'} (baseline={approve_baseline}).",
            )
            if not is_any_agent_online(db):
                process_file_event_payload(
                    db,
                    {
                        "agent_id": "web-console",
                        "event_type": "modified" if existed else "created",
                        "relative_path": norm_rel,
                        "sha256_before": sha_before,
                        "sha256_after": sha_after,
                        "file_size": target.stat().st_size,
                        "magic_suspicious": magic_bad,
                        "magic_reason": magic_msg,
                    },
                )
        return jsonify({"status": "ok", "relative_path": norm_rel, "sha256": sha_after}), 201

    @app.post("/api/files/upload")
    @require_permission("manage_files")
    def upload_managed_file():
        if "file" not in request.files:
            return jsonify({"error": "Файл сонгогдоогүй байна."}), 400
        up = request.files["file"]
        raw_name = Path(up.filename or "").name
        if not raw_name:
            return jsonify({"error": "Файлын нэр хоосон байна."}), 400
        try:
            target = safe_resolve_under(watch_dir, raw_name)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        norm_rel = normalize_relative_path(str(target.relative_to(watch_dir)))
        if is_vercel:
            content_bytes = up.read()
            with SessionLocal() as db:
                stored = db.scalar(select(ManagedFile).where(ManagedFile.relative_path == norm_rel))
                existed = bool(stored and stored.quarantine_name is None)
                if stored is None:
                    stored = ManagedFile(
                        relative_path=norm_rel,
                        content=content_bytes,
                        file_size=len(content_bytes),
                        sha256_hash=sha_after,
                    )
                    db.add(stored)
                else:
                    stored.content = content_bytes
                    stored.file_size = len(content_bytes)
                    stored.sha256_hash = sha_after
                    stored.quarantine_name = None
                stored.updated_at = utc_now()
                stored.updated_by = g.current_user.username
                sha_after = sha256_content(content_bytes)
                sha_before = stored.sha256_hash if existed else None
                magic_bad, magic_msg = inspect_magic_content(content_bytes, Path(norm_rel).suffix.lower())
                db.flush()

                append_audit(
                    db,
                    actor_username=g.current_user.username,
                    actor_role=g.current_user.role,
                    action="FILE_UPLOAD",
                    target=norm_rel,
                    details=f"Файл байршууллаа ({len(content_bytes)} bytes).",
                )
                process_file_event_payload(
                    db,
                    {
                        "agent_id": "web-console",
                        "event_type": "modified" if existed else "created",
                        "relative_path": norm_rel,
                        "sha256_before": sha_before,
                        "sha256_after": sha_after,
                        "file_size": len(content_bytes),
                        "magic_suspicious": magic_bad,
                        "magic_reason": magic_msg,
                    },
                )
            return jsonify({"status": "ok", "relative_path": norm_rel, "sha256": sha_after}), 201

        existed = target.exists()
        sha_before = compute_sha256(target) if existed else None
        up.save(target)
        norm_rel = normalize_relative_path(str(target.relative_to(watch_dir)))
        sha_after = compute_sha256(target)
        magic_bad, magic_msg = inspect_magic_bytes(target)

        with SessionLocal() as db:
            append_audit(
                db,
                actor_username=g.current_user.username,
                actor_role=g.current_user.role,
                action="FILE_UPLOAD",
                target=norm_rel,
                details=f"Файл байршууллаа ({target.stat().st_size} bytes).",
            )
            if is_vercel or not is_any_agent_online(db):
                process_file_event_payload(
                    db,
                    {
                        "agent_id": "web-console",
                        "event_type": "modified" if existed else "created",
                        "relative_path": norm_rel,
                        "sha256_before": sha_before,
                        "sha256_after": sha_after,
                        "file_size": target.stat().st_size,
                        "magic_suspicious": magic_bad,
                        "magic_reason": magic_msg,
                    },
                )
        return jsonify({"status": "ok", "relative_path": norm_rel, "sha256": sha_after}), 201

    @app.post("/api/files/delete")
    @require_permission("manage_files")
    def delete_managed_file():
        data = request.get_json(silent=True) or {}
        rel_path = str(data.get("relative_path", "")).strip()
        try:
            target = safe_resolve_under(watch_dir, rel_path)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        norm_rel = normalize_relative_path(str(target.relative_to(watch_dir)))
        if is_vercel:
            with SessionLocal() as db:
                stored = db.scalar(
                    select(ManagedFile).where(
                        ManagedFile.relative_path == norm_rel,
                        ManagedFile.quarantine_name.is_(None),
                    )
                )
                if not stored:
                    return jsonify({"error": "Устгах файл олдсонгүй."}), 404
                sha_before = sha256_content(bytes(stored.content))
                db.delete(stored)
                db.flush()
                append_audit(
                    db,
                    actor_username=g.current_user.username,
                    actor_role=g.current_user.role,
                    action="FILE_DELETE",
                    target=norm_rel,
                    details="Вэб самбараас файл устгалаа.",
                )
                process_file_event_payload(
                    db,
                    {
                        "agent_id": "web-console",
                        "event_type": "deleted",
                        "relative_path": norm_rel,
                        "sha256_before": sha_before,
                        "sha256_after": None,
                        "file_size": 0,
                    },
                )
            return jsonify({"status": "ok", "relative_path": norm_rel})

        if not target.exists() or not target.is_file():
            return jsonify({"error": "Устгах файл олдсонгүй."}), 404
        sha_before = compute_sha256(target)
        target.unlink()

        with SessionLocal() as db:
            append_audit(
                db,
                actor_username=g.current_user.username,
                actor_role=g.current_user.role,
                action="FILE_DELETE",
                target=norm_rel,
                details="Веб самбараас файл устгалаа.",
            )
            if is_vercel or not is_any_agent_online(db):
                process_file_event_payload(
                    db,
                    {
                        "agent_id": "web-console",
                        "event_type": "deleted",
                        "relative_path": norm_rel,
                        "sha256_before": sha_before,
                        "sha256_after": None,
                        "file_size": 0,
                    },
                )
        return jsonify({"status": "ok", "relative_path": norm_rel})

    @app.post("/api/files/baseline")
    @require_permission("update_baseline")
    def approve_file_baseline():
        data = request.get_json(silent=True) or {}
        rel_path = str(data.get("relative_path", "")).strip()
        try:
            target = safe_resolve_under(watch_dir, rel_path)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        norm_rel = normalize_relative_path(str(target.relative_to(watch_dir)))
        if is_vercel:
            with SessionLocal() as db:
                stored = db.scalar(
                    select(ManagedFile).where(
                        ManagedFile.relative_path == norm_rel,
                        ManagedFile.quarantine_name.is_(None),
                    )
                )
                if not stored:
                    return jsonify({"error": "Файл хадгалалтаас олдсонгүй."}), 404
                content = bytes(stored.content)
                digest = sha256_content(content)
                baseline = db.scalar(select(FileBaseline).where(FileBaseline.relative_path == norm_rel))
                if not baseline:
                    baseline = FileBaseline(relative_path=norm_rel)
                    db.add(baseline)
                baseline.sha256_hash = digest
                baseline.file_size = len(content)
                baseline.extension = Path(norm_rel).suffix.lower()
                baseline.status = "MATCHED"
                baseline.approved_by = g.current_user.username
                baseline.updated_at = utc_now()
                baseline.last_verified_at = utc_now()
                db.commit()
                append_audit(
                    db,
                    actor_username=g.current_user.username,
                    actor_role=g.current_user.role,
                    action="BASELINE_APPROVE",
                    target=norm_rel,
                    details=f"SHA-256 суурь утга шинэчлэгдлээ: {digest}",
                )
            return jsonify({"status": "ok", "relative_path": norm_rel, "sha256": digest})

        if not target.exists() or not target.is_file():
            return jsonify({"error": "Файл диск дээр олдсонгүй."}), 404

        digest = compute_sha256(target)
        size = target.stat().st_size

        with SessionLocal() as db:
            b = db.scalar(select(FileBaseline).where(FileBaseline.relative_path == norm_rel))
            if not b:
                b = FileBaseline(relative_path=norm_rel)
                db.add(b)
            b.sha256_hash = digest
            b.file_size = size
            b.extension = target.suffix.lower()
            b.status = "MATCHED"
            b.approved_by = g.current_user.username
            b.updated_at = utc_now()
            b.last_verified_at = utc_now()
            db.commit()

            append_audit(
                db,
                actor_username=g.current_user.username,
                actor_role=g.current_user.role,
                action="BASELINE_APPROVE",
                target=norm_rel,
                details=f"SHA-256 суурь утга шинэчлэгдлээ: {digest}",
            )
        return jsonify({"status": "ok", "relative_path": norm_rel, "sha256": digest})

    @app.post("/api/files/scan")
    @require_permission("run_integrity_scan")
    def trigger_integrity_scan():
        with SessionLocal() as db:
            summary = run_disk_integrity_scan(db, g.current_user.username)
        return jsonify({"status": "ok", "summary": summary})

    @app.post("/api/files/quarantine")
    @require_permission("quarantine_files")
    def quarantine_file():
        data = request.get_json(silent=True) or {}
        rel_path = str(data.get("relative_path", "")).strip()
        try:
            target = safe_resolve_under(watch_dir, rel_path)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        norm_rel = normalize_relative_path(str(target.relative_to(watch_dir)))
        safe_prefix = norm_rel.replace("/", "__")
        if is_vercel:
            quar_name = f"{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%d%H%M%S%f')}__{safe_prefix}.quar"
            with SessionLocal() as db:
                stored = db.scalar(
                    select(ManagedFile).where(
                        ManagedFile.relative_path == norm_rel,
                        ManagedFile.quarantine_name.is_(None),
                    )
                )
                if not stored:
                    return jsonify({"error": "Тусгаарлах файл олдсонгүй."}), 404
                stored.quarantine_name = quar_name
                stored.updated_at = utc_now()
                stored.updated_by = g.current_user.username
                baseline = db.scalar(select(FileBaseline).where(FileBaseline.relative_path == norm_rel))
                if baseline:
                    baseline.status = "QUARANTINED"
                    baseline.updated_at = utc_now()
                db.add(
                    FileEvent(
                        timestamp=utc_now(),
                        agent_id="web-console",
                        event_type="quarantined",
                        relative_path=norm_rel,
                        dest_path=quar_name,
                        risk_level="HIGH",
                        risk_score=70,
                        reasons_json=json.dumps(["Файлыг тусгаарлалаа"], ensure_ascii=False),
                        details=f"Тусгаарласан файл: {quar_name}",
                    )
                )
                db.commit()
                append_audit(
                    db,
                    actor_username=g.current_user.username,
                    actor_role=g.current_user.role,
                    action="FILE_QUARANTINE",
                    target=norm_rel,
                    details=f"Тусгаарласан нэр: {quar_name}",
                )
            return jsonify({"status": "ok", "quarantined_as": quar_name})

        if not target.exists() or not target.is_file():
            return jsonify({"error": "Тусгаарлах файл олдсонгүй."}), 404

        quar_name = f"{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%d%H%M%S')}__{safe_prefix}.quar"
        dest = quarantine_dir / quar_name
        shutil.move(str(target), str(dest))

        with SessionLocal() as db:
            b = db.scalar(select(FileBaseline).where(FileBaseline.relative_path == norm_rel))
            if b:
                b.status = "QUARANTINED"
                b.updated_at = utc_now()
            db.add(
                FileEvent(
                    timestamp=utc_now(),
                    agent_id="web-console",
                    event_type="quarantined",
                    relative_path=norm_rel,
                    dest_path=quar_name,
                    risk_level="HIGH",
                    risk_score=70,
                    reasons_json=json.dumps(["Аюулгүй байдлын баг файлыг тусгаарлалаа"], ensure_ascii=False),
                    details=f"Тусгаарласан файл: {quar_name}",
                )
            )
            db.commit()
            append_audit(
                db,
                actor_username=g.current_user.username,
                actor_role=g.current_user.role,
                action="FILE_QUARANTINE",
                target=norm_rel,
                details=f"Тусгаарласан нэр: {quar_name}",
            )
        return jsonify({"status": "ok", "quarantined_as": quar_name})

    @app.post("/api/files/restore")
    @require_permission("quarantine_files")
    def restore_quarantined_file():
        data = request.get_json(silent=True) or {}
        quar_name = str(data.get("filename", "")).strip()
        try:
            q_path = safe_resolve_under(quarantine_dir, quar_name)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        if is_vercel:
            with SessionLocal() as db:
                stored = db.scalar(select(ManagedFile).where(ManagedFile.quarantine_name == quar_name))
                if not stored:
                    return jsonify({"error": "Тусгаарлагдсан файл олдсонгүй."}), 404
                norm_rel = stored.relative_path
                sha = stored.sha256_hash
                file_size = stored.file_size
                stored.quarantine_name = None
                stored.updated_at = utc_now()
                stored.updated_by = g.current_user.username
                baseline = db.scalar(select(FileBaseline).where(FileBaseline.relative_path == norm_rel))
                if baseline:
                    baseline.status = "MATCHED" if baseline.sha256_hash == sha else "MODIFIED"
                    baseline.updated_at = utc_now()
                db.add(
                    FileEvent(
                        timestamp=utc_now(),
                        agent_id="web-console",
                        event_type="restored",
                        relative_path=norm_rel,
                        sha256_after=sha,
                        file_size=file_size,
                        risk_level="LOW",
                        risk_score=15,
                        reasons_json=json.dumps(["Тусгаарлагдсан файлыг сэргээв"], ensure_ascii=False),
                        details=f"Сэргээв: {quar_name}",
                    )
                )
                db.commit()
                append_audit(
                    db,
                    actor_username=g.current_user.username,
                    actor_role=g.current_user.role,
                    action="FILE_RESTORE",
                    target=norm_rel,
                    details=f"{quar_name}-аас сэргээв.",
                )
            return jsonify({"status": "ok", "relative_path": norm_rel})

        if not q_path.exists() or not q_path.is_file():
            return jsonify({"error": "Тусгаарлагдсан файл олдсонгүй."}), 404

        # Parse "<timestamp>__<relative__path>.quar"
        stripped = quar_name
        if "__" in stripped:
            stripped = stripped.split("__", 1)[1]
        if stripped.endswith(".quar"):
            stripped = stripped[:-5]
        restored_rel = stripped.replace("__", "/")
        try:
            dest = safe_resolve_under(watch_dir, restored_rel)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(q_path), str(dest))

        norm_rel = normalize_relative_path(str(dest.relative_to(watch_dir)))
        sha = compute_sha256(dest)
        with SessionLocal() as db:
            b = db.scalar(select(FileBaseline).where(FileBaseline.relative_path == norm_rel))
            if b:
                b.status = "MATCHED" if b.sha256_hash == sha else "MODIFIED"
            db.add(
                FileEvent(
                    timestamp=utc_now(),
                    agent_id="web-console",
                    event_type="restored",
                    relative_path=norm_rel,
                    sha256_after=sha,
                    file_size=dest.stat().st_size,
                    risk_level="LOW",
                    risk_score=15,
                    reasons_json=json.dumps(["Тусгаарлагдсан файлыг сэргээсэн"], ensure_ascii=False),
                    details=f"Сэргээсэн: {quar_name}",
                )
            )
            db.commit()
            append_audit(
                db,
                actor_username=g.current_user.username,
                actor_role=g.current_user.role,
                action="FILE_RESTORE",
                target=norm_rel,
                details=f"{quar_name}-аас сэргээсэн.",
            )
        return jsonify({"status": "ok", "relative_path": norm_rel})

    # ----------------------- Alerts & Logs API -----------------------
    @app.get("/api/alerts")
    @require_permission("view_alerts")
    def list_alerts():
        status_filter = request.args.get("status", "ALL").strip().upper() or "ALL"
        severity_filter = request.args.get("severity", "ALL").strip().upper() or "ALL"
        return jsonify(build_alerts_data(status_filter, severity_filter))

    @app.patch("/api/alerts/<int:alert_id>")
    @require_permission("manage_alerts")
    def update_alert(alert_id: int):
        data = request.get_json(silent=True) or {}
        new_status = str(data.get("status", "")).upper().strip()
        note = str(data.get("resolution_note", "")).strip()
        if new_status not in {"OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"}:
            return jsonify({"error": "Сэрэмжлүүлгийн буруу төлөв."}), 400

        with SessionLocal() as db:
            alert = db.get(SecurityAlert, alert_id)
            if not alert:
                return jsonify({"error": "Сэрэмжлүүлэг олдсонгүй."}), 404
            alert.status = new_status
            alert.handled_by = g.current_user.username
            if note:
                alert.resolution_note = note
            alert.updated_at = utc_now()
            db.commit()
            db.refresh(alert)
            append_audit(
                db,
                actor_username=g.current_user.username,
                actor_role=g.current_user.role,
                action="ALERT_UPDATE",
                target=f"alert#{alert_id}",
                details=f"status={new_status}; note={note}",
            )
            return jsonify({"status": "ok", "alert": alert.to_dict()})

    @app.get("/api/events")
    @require_permission("view_events")
    def list_events():
        risk_filter = request.args.get("risk_level", "ALL").strip().upper() or "ALL"
        type_filter = request.args.get("event_type", "all").strip().lower() or "all"
        q = request.args.get("q", "").strip()
        limit = min(int(request.args.get("limit", 150)), 500)
        return jsonify(build_events_data(risk_filter, type_filter, q, limit))

    @app.get("/api/audit")
    @require_permission("view_audit")
    def list_audit_logs():
        limit = min(int(request.args.get("limit", 150)), 500)
        with SessionLocal() as db:
            rows = [a.to_dict() for a in db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)).all()]
            return jsonify({"audit_logs": rows})

    @app.get("/api/audit/verify")
    @require_permission("verify_audit")
    def verify_audit():
        with SessionLocal() as db:
            result = verify_audit_chain_rows(db)
            append_audit(
                db,
                actor_username=g.current_user.username,
                actor_role=g.current_user.role,
                action="AUDIT_CHAIN_VERIFY",
                target="audit_logs",
                status="SUCCESS" if result["valid"] else "FAILED",
                details=f"valid={result['valid']} total={result['total_entries']}",
            )
            return jsonify(result)

    # ----------------------- Rules & Configuration API -----------------------
    @app.get("/api/rules")
    @require_permission("manage_rules")
    def get_rules_and_policy():
        with SessionLocal() as db:
            rules = [r.to_dict() for r in db.scalars(select(DetectionRule).order_by(DetectionRule.id.asc())).all()]
        return jsonify({"rules": rules, "detection": cfg["detection"]})

    @app.put("/api/rules/<int:rule_id>")
    @require_permission("manage_rules")
    def toggle_rule(rule_id: int):
        data = request.get_json(silent=True) or {}
        with SessionLocal() as db:
            rule = db.get(DetectionRule, rule_id)
            if not rule:
                return jsonify({"error": "Дүрэм олдсонгүй."}), 404
            if "enabled" in data:
                rule.enabled = bool(data["enabled"])
            if "severity" in data and str(data["severity"]).upper() in SEVERITY_ORDER:
                rule.severity = str(data["severity"]).upper()
            rule.updated_at = utc_now()
            db.commit()
            db.refresh(rule)
            append_audit(
                db,
                actor_username=g.current_user.username,
                actor_role=g.current_user.role,
                action="RULE_UPDATE",
                target=rule.rule_code,
                details=f"enabled={rule.enabled} severity={rule.severity}",
            )
            return jsonify({"status": "ok", "rule": rule.to_dict()})

    @app.put("/api/policy")
    @require_permission("manage_rules")
    def update_detection_policy():
        data = request.get_json(silent=True) or {}
        det = cfg["detection"]
        if "allowed_extensions" in data and isinstance(data["allowed_extensions"], list):
            det["allowed_extensions"] = sanitize_allowed_extensions(data["allowed_extensions"])
        if "suspicious_extensions" in data and isinstance(data["suspicious_extensions"], list):
            det["suspicious_extensions"] = sanitize_allowed_extensions(data["suspicious_extensions"])
        if "burst_threshold_count" in data:
            det["burst_threshold_count"] = max(2, int(data["burst_threshold_count"]))
        if "burst_window_seconds" in data:
            det["burst_window_seconds"] = max(1, int(data["burst_window_seconds"]))
        if "access_burst_threshold_count" in data:
            det["access_burst_threshold_count"] = max(2, int(data["access_burst_threshold_count"]))
        if "access_burst_window_seconds" in data:
            det["access_burst_window_seconds"] = max(1, int(data["access_burst_window_seconds"]))
        if "max_file_size_mb" in data:
            det["max_file_size_mb"] = max(1, int(data["max_file_size_mb"]))
        if "flag_off_hours" in data:
            det["flag_off_hours"] = bool(data["flag_off_hours"])
        if "auto_quarantine_critical" in data:
            det["auto_quarantine_critical"] = bool(data["auto_quarantine_critical"])

        risk_engine.update_config(det)
        if not app.config["TESTING"] and not is_vercel:
            save_config(cfg)

        with SessionLocal() as db:
            append_audit(
                db,
                actor_username=g.current_user.username,
                actor_role=g.current_user.role,
                action="POLICY_UPDATE",
                target="config.json",
                details="Эрсдэл илрүүлэх бодлогын тохиргоо шинэчлэгдлээ.",
            )
        return jsonify({"status": "ok", "detection": det})

    # ----------------------- User & RBAC Management API -----------------------
    @app.get("/api/users")
    @require_permission("manage_users")
    def list_users():
        with SessionLocal() as db:
            users = [u.to_dict() for u in db.scalars(select(User).order_by(User.id.asc())).all()]
        return jsonify({"users": users, "roles": list(VALID_ROLES)})

    @app.post("/api/users")
    @require_permission("manage_users")
    def create_user():
        data = request.get_json(silent=True) or {}
        username = str(data.get("username", "")).strip()
        full_name = str(data.get("full_name", "")).strip()
        email = str(data.get("email", "")).strip()
        password = str(data.get("password", ""))
        role = str(data.get("role", "viewer")).lower().strip()

        if not username or len(username) < 3:
            return jsonify({"error": "Хэрэглэгчийн нэр 3-аас дээш тэмдэгттэй байна."}), 400
        if role not in VALID_ROLES:
            return jsonify({"error": f"Зөвшөөрөгдсөн эрх: {', '.join(VALID_ROLES)}"}), 400
        ok_pw, pw_msg = validate_password_strength(password)
        if not ok_pw:
            return jsonify({"error": pw_msg}), 400

        with SessionLocal() as db:
            exists = db.scalar(select(User).where(User.username == username))
            if exists:
                return jsonify({"error": "Энэ хэрэглэгчийн нэр бүртгэлтэй байна."}), 409
            u = User(
                username=username,
                full_name=full_name,
                email=email,
                password_hash=hash_password(password),
                role=role,
                is_active=True,
            )
            db.add(u)
            db.commit()
            db.refresh(u)
            append_audit(
                db,
                actor_username=g.current_user.username,
                actor_role=g.current_user.role,
                action="USER_CREATE",
                target=username,
                details=f"role={role}",
            )
            return jsonify({"status": "ok", "user": u.to_dict()}), 201

    @app.patch("/api/users/<int:user_id>")
    @require_permission("manage_users")
    def update_user(user_id: int):
        data = request.get_json(silent=True) or {}
        with SessionLocal() as db:
            u = db.get(User, user_id)
            if not u:
                return jsonify({"error": "Хэрэглэгч олдсонгүй."}), 404
            if "role" in data:
                new_role = str(data["role"]).lower().strip()
                if new_role not in VALID_ROLES:
                    return jsonify({"error": "Буруу эрхийн түвшин."}), 400
                if u.id == g.current_user.id and new_role != "admin":
                    return jsonify({"error": "Өөрийн админ эрхийг бууруулах боломжгүй."}), 400
                u.role = new_role
            if "is_active" in data:
                if u.id == g.current_user.id and not bool(data["is_active"]):
                    return jsonify({"error": "Өөрийн бүртгэлийг идэвхгүй болгох боломжгүй."}), 400
                u.is_active = bool(data["is_active"])
                if u.is_active:
                    u.failed_attempts = 0
                    u.locked_until = None
            if "password" in data and data["password"]:
                ok_pw, pw_msg = validate_password_strength(str(data["password"]))
                if not ok_pw:
                    return jsonify({"error": pw_msg}), 400
                u.password_hash = hash_password(str(data["password"]))
            db.commit()
            db.refresh(u)
            append_audit(
                db,
                actor_username=g.current_user.username,
                actor_role=g.current_user.role,
                action="USER_UPDATE",
                target=u.username,
                details=f"role={u.role} active={u.is_active}",
            )
            return jsonify({"status": "ok", "user": u.to_dict()})

    # ----------------------- Reports API -----------------------
    @app.get("/api/reports")
    @require_permission("view_reports")
    def list_reports():
        return jsonify(build_reports_data())

    @app.post("/api/reports/generate")
    @require_permission("export_reports")
    def create_report():
        from secmon.reporting import generate_security_report

        data = request.get_json(silent=True) or {}
        fmt = str(data.get("format", "xlsx")).lower().strip()
        rtype = str(data.get("report_type", "full_security_summary")).strip()
        try:
            with SessionLocal() as db:
                rec = generate_security_report(
                    db=db,
                    reports_dir=reports_dir,
                    created_by=g.current_user.username,
                    report_format=fmt,
                    report_type=rtype,
                )
                append_audit(
                    db,
                    actor_username=g.current_user.username,
                    actor_role=g.current_user.role,
                    action="REPORT_GENERATE",
                    target=rec.filename,
                    details=f"format={rec.format} rows={rec.row_count} sha256={rec.sha256_hash[:12]}",
                )
                return jsonify({"status": "ok", "report": rec.to_dict()}), 201
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.get("/api/reports/download/<path:filename>")
    @require_permission("view_reports")
    def download_report(filename: str):
        try:
            target = safe_resolve_under(reports_dir, filename)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        if not target.exists() or not target.is_file():
            return jsonify({"error": "Тайлангийн файл олдсонгүй."}), 404
        return send_from_directory(reports_dir, target.name, as_attachment=True)

    return app


class KeepAliveHandler(WSGIRequestHandler):
    """HTTP/1.1 handler with TCP_NODELAY enabling persistent low-latency TLS connections."""

    protocol_version = "HTTP/1.1"

    def setup(self) -> None:
        super().setup()
        try:
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass


# Top-level WSGI/Flask entrypoint for Vercel and Gunicorn (`server:app`)
if "pytest" in sys.modules:
    app = create_app(
        config_override={"testing": True, "server": {"use_https": False}},
        base_dir=Path(tempfile.gettempdir()) / "secmon_pytest_entrypoint",
    )
else:
    app = create_app()


if __name__ == "__main__":
    secmon_ext = app.extensions["secmon"]
    cfg = secmon_ext["config"]
    srv = cfg["server"]
    host = srv.get("host", "0.0.0.0")
    port = int(srv.get("port", 8443))
    use_https = bool(srv.get("use_https", True))

    ssl_ctx = None
    if use_https:
        ssl_ctx = (str(secmon_ext["cert_path"]), str(secmon_ext["key_path"]))
        logging.getLogger("secmon.server").info("Starting SecFileGuard HTTPS server at https://%s:%s", host, port)
    else:
        logging.getLogger("secmon.server").info("Starting SecFileGuard HTTP server at http://%s:%s", host, port)

    app.run(
        host=host,
        port=port,
        ssl_context=ssl_ctx,
        threaded=True,
        use_reloader=False,
        request_handler=KeepAliveHandler,
    )
