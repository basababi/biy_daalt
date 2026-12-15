"""SQLAlchemy ORM models and database initialization for SecFileGuard."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    Text,
    create_engine,
    event,
    select,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker


def utc_now() -> dt.datetime:
    """Return current UTC timestamp (naive UTC for consistent SQLite storage)."""
    return dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)


class Base(DeclarativeBase):
    """Base ORM class."""


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    email: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="viewer")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    failed_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False, default=utc_now)
    last_login: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "username": self.username,
            "full_name": self.full_name,
            "email": self.email,
            "role": self.role,
            "is_active": self.is_active,
            "failed_attempts": self.failed_attempts,
            "locked_until": self.locked_until.isoformat() if self.locked_until else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "last_login": self.last_login.isoformat() if self.last_login else None,
        }


class AgentNode(Base):
    __tablename__ = "agents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    agent_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    hostname: Mapped[str] = mapped_column(String(128), nullable=False, default="unknown")
    os_info: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    python_version: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    observer_backend: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    watch_dir: Mapped[str] = mapped_column(String(255), nullable=False, default="watched")
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="ONLINE")
    queue_depth: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    monitored_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_seen: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False, default=utc_now)

    def to_dict(self) -> dict[str, Any]:
        is_online = (utc_now() - self.last_seen).total_seconds() < 45 if self.last_seen else False
        return {
            "id": self.id,
            "agent_id": self.agent_id,
            "hostname": self.hostname,
            "os_info": self.os_info,
            "python_version": self.python_version,
            "observer_backend": self.observer_backend,
            "watch_dir": self.watch_dir,
            "ip_address": self.ip_address,
            "status": "ONLINE" if is_online else "OFFLINE",
            "queue_depth": self.queue_depth,
            "monitored_count": self.monitored_count,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
        }


class FileBaseline(Base):
    __tablename__ = "file_baselines"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    relative_path: Mapped[str] = mapped_column(String(512), unique=True, nullable=False, index=True)
    sha256_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    file_size: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    extension: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="MATCHED")
    approved_by: Mapped[str] = mapped_column(String(64), nullable=False, default="system")
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False, default=utc_now)
    last_verified_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "relative_path": self.relative_path,
            "sha256_hash": self.sha256_hash,
            "file_size": self.file_size,
            "extension": self.extension,
            "status": self.status,
            "approved_by": self.approved_by,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "last_verified_at": self.last_verified_at.isoformat() if self.last_verified_at else None,
        }


class ManagedFile(Base):
    __tablename__ = "managed_files"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    relative_path: Mapped[str] = mapped_column(String(512), unique=True, nullable=False, index=True)
    content: Mapped[bytes] = mapped_column(LargeBinary, nullable=False, deferred=True)
    file_size: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False, default=utc_now)
    updated_by: Mapped[str] = mapped_column(String(64), nullable=False, default="system")
    quarantine_name: Mapped[str | None] = mapped_column(String(512), nullable=True, unique=True)


class FileEvent(Base):
    __tablename__ = "file_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    timestamp: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False, default=utc_now, index=True)
    agent_id: Mapped[str] = mapped_column(String(64), nullable=False, default="local", index=True)
    event_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    relative_path: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    dest_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    sha256_before: Mapped[str | None] = mapped_column(String(64), nullable=True)
    sha256_after: Mapped[str | None] = mapped_column(String(64), nullable=True)
    file_size: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    extension: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False, default="LOW", index=True)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    reasons_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    details: Mapped[str] = mapped_column(Text, nullable=False, default="")

    def to_dict(self) -> dict[str, Any]:
        try:
            reasons = json.loads(self.reasons_json or "[]")
        except json.JSONDecodeError:
            reasons = []
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "agent_id": self.agent_id,
            "event_type": self.event_type,
            "relative_path": self.relative_path,
            "dest_path": self.dest_path,
            "sha256_before": self.sha256_before,
            "sha256_after": self.sha256_after,
            "file_size": self.file_size,
            "extension": self.extension,
            "risk_level": self.risk_level,
            "risk_score": self.risk_score,
            "reasons": reasons,
            "details": self.details,
        }


class SecurityAlert(Base):
    __tablename__ = "security_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False, default=utc_now, index=True)
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False, default=utc_now)
    event_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("file_events.id"), nullable=True)
    agent_id: Mapped[str] = mapped_column(String(64), nullable=False, default="local")
    relative_path: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="MEDIUM", index=True)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    rule_code: Mapped[str] = mapped_column(String(64), nullable=False, default="GENERAL")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="OPEN", index=True)
    handled_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    resolution_note: Mapped[str] = mapped_column(Text, nullable=False, default="")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "event_id": self.event_id,
            "agent_id": self.agent_id,
            "relative_path": self.relative_path,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "risk_score": self.risk_score,
            "rule_code": self.rule_code,
            "status": self.status,
            "handled_by": self.handled_by,
            "resolution_note": self.resolution_note,
        }


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    timestamp: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False, default=utc_now, index=True)
    actor_username: Mapped[str] = mapped_column(String(64), nullable=False)
    actor_role: Mapped[str] = mapped_column(String(32), nullable=False, default="system")
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False, default="127.0.0.1")
    action: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    target: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="SUCCESS")
    details: Mapped[str] = mapped_column(Text, nullable=False, default="")
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="GENESIS")
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "actor_username": self.actor_username,
            "actor_role": self.actor_role,
            "ip_address": self.ip_address,
            "action": self.action,
            "target": self.target,
            "status": self.status,
            "details": self.details,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }


class DetectionRule(Base):
    __tablename__ = "detection_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    rule_code: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="HIGH")
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    config_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False, default=utc_now)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "rule_code": self.rule_code,
            "name": self.name,
            "description": self.description,
            "severity": self.severity,
            "enabled": self.enabled,
            "config_json": self.config_json,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


class ReportRecord(Base):
    __tablename__ = "report_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False, default=utc_now)
    created_by: Mapped[str] = mapped_column(String(64), nullable=False)
    report_type: Mapped[str] = mapped_column(String(64), nullable=False)
    format: Mapped[str] = mapped_column(String(16), nullable=False)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    row_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "created_by": self.created_by,
            "report_type": self.report_type,
            "format": self.format,
            "filename": self.filename,
            "sha256_hash": self.sha256_hash,
            "row_count": self.row_count,
        }


DEFAULT_DETECTION_RULES = [
    {
        "rule_code": "RULE_BASELINE_TAMPER",
        "name": "Файлын бүрэн бүтэн байдлын зөрчил (Baseline Mismatch)",
        "description": "Батлагдсан суурь (baseline) файлын SHA-256 хэш өөрчлөгдөх, устгагдах эсвэл зөөгдөх үед анхааруулна.",
        "severity": "CRITICAL",
        "enabled": True,
    },
    {
        "rule_code": "RULE_MAGIC_MASQUERADE",
        "name": "Хуурамч өргөтгөл ба Magic-Byte сэжиг",
        "description": "Файлын дотоод бинар толгой (MZ, ELF, #!) нь файлын нэрийн өргөтгөлтэй зөрөх үед илрүүлнэ.",
        "severity": "CRITICAL",
        "enabled": True,
    },
    {
        "rule_code": "RULE_DOUBLE_EXTENSION",
        "name": "Давхар өргөтгөлөөр өнгөлөн далдлалт",
        "description": "Жишээ нь report.pdf.exe гэх мэт гүйцэтгэх файлыг хоёр өргөтгөлөөр нуусан эсэхийг шалгана.",
        "severity": "CRITICAL",
        "enabled": True,
    },
    {
        "rule_code": "RULE_SUSPICIOUS_EXT",
        "name": "Эрсдэлтэй гүйцэтгэх файл / скрипт",
        "description": ".exe, .bat, .ps1, .sh, .dll, .vbs зэрэг аюултай өргөтгөлтэй файл үүсэх, өөрчлөгдөх үед бүртгэнэ.",
        "severity": "HIGH",
        "enabled": True,
    },
    {
        "rule_code": "RULE_SENSITIVE_PATTERN",
        "name": "Эмзэг тохиргоо ба нууц түлхүүрийн файл",
        "description": ".env, password, secret, .key, .pem, id_rsa зэрэг эмзэг файлын хандалт, өөрчлөлтийг хянана.",
        "severity": "HIGH",
        "enabled": True,
    },
    {
        "rule_code": "RULE_BURST_ACTIVITY",
        "name": "Олон файлын огцом өөрчлөлт (Ransomware Burst)",
        "description": "Богино хугацаанд олон файл дараалан үүсгэх, өөрчлөх, устгах хэвийн бус давтамжийг илрүүлнэ.",
        "severity": "CRITICAL",
        "enabled": True,
    },
    {
        "rule_code": "RULE_ACCESS_BURST",
        "name": "Файлын хандалтын огцом өсөлт",
        "description": "Нэг хэрэглэгч богино хугацаанд олон файл унших үед өгөгдөл бөөнөөр цуглуулах эрсдэлийг илрүүлнэ.",
        "severity": "HIGH",
        "enabled": True,
    },
    {
        "rule_code": "RULE_UNAPPROVED_EXT",
        "name": "Зөвшөөрөгдөөгүй өргөтгөл (Allowlist зөрчил)",
        "description": "Тохиргоонд заасан зөвшөөрөгдсөн өргөтгөлийн жагсаалтаас гадуурх файл илрүүлнэ.",
        "severity": "MEDIUM",
        "enabled": True,
    },
    {
        "rule_code": "RULE_LARGE_FILE",
        "name": "Хэт том хэмжээтэй файл",
        "description": "Тогтоосон дээд хязгаараас хэтэрсэн файл хяналтын хавтсанд орж ирэх үед анхааруулна.",
        "severity": "MEDIUM",
        "enabled": True,
    },
    {
        "rule_code": "RULE_OFF_HOURS",
        "name": "Ажлын бус цагийн файлын хөдөлгөөн",
        "description": "Тохируулсан ажлын цагаас гадуур файл өөрчлөгдөх үед анхааруулна.",
        "severity": "MEDIUM",
        "enabled": False,
    },
]


def create_db_engine(
    db_path: Path,
    database_url: str | None = None,
    require_database_url: bool = False,
):
    """Create a persistent PostgreSQL engine or the local SQLite engine."""
    database_url = (database_url or "").strip()
    if require_database_url and not database_url:
        raise RuntimeError(
            "DATABASE_URL must point to a persistent PostgreSQL database in Vercel. "
            "The serverless filesystem cannot safely store application data."
        )
    if database_url:
        if database_url.startswith("postgres://"):
            database_url = "postgresql+psycopg://" + database_url.removeprefix("postgres://")
        elif database_url.startswith("postgresql://"):
            database_url = "postgresql+psycopg://" + database_url.removeprefix("postgresql://")
        if not database_url.startswith("postgresql+psycopg://"):
            raise RuntimeError("DATABASE_URL must use PostgreSQL (postgresql://...).")
        return create_engine(
            database_url,
            future=True,
            pool_pre_ping=True,
            pool_size=1,
            max_overflow=0,
        )

    db_path.parent.mkdir(parents=True, exist_ok=True)
    engine = create_engine(
        f"sqlite:///{db_path.as_posix()}",
        connect_args={"check_same_thread": False, "timeout": 30},
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _set_sqlite_pragmas(dbapi_connection, _connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL;")
        cursor.execute("PRAGMA foreign_keys=ON;")
        cursor.execute("PRAGMA synchronous=NORMAL;")
        cursor.close()

    return engine


def init_database(engine) -> sessionmaker[Session]:
    """Create tables and seed default detection rules if missing."""
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    with session_factory() as db:
        existing_codes = set(db.scalars(select(DetectionRule.rule_code)).all())
        for rule_def in DEFAULT_DETECTION_RULES:
            if rule_def["rule_code"] not in existing_codes:
                db.add(
                    DetectionRule(
                        rule_code=rule_def["rule_code"],
                        name=rule_def["name"],
                        description=rule_def["description"],
                        severity=rule_def["severity"],
                        enabled=rule_def["enabled"],
                    )
                )
        db.commit()

    return session_factory
