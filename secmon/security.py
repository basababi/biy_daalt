"""Security primitives: bcrypt password hashing, RBAC, path guard, SHA-256, magic bytes, audit chain."""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import re
from pathlib import Path
from typing import Iterable

try:
    import bcrypt  # type: ignore

    HAS_BCRYPT = True
except ImportError:  # pragma: no cover - fallback only if bcrypt is not installed on host
    bcrypt = None  # type: ignore
    HAS_BCRYPT = False

logger = logging.getLogger("secmon.security")

VALID_ROLES = ("admin", "analyst", "viewer")

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "viewer": {
        "view_dashboard",
        "view_files",
        "view_events",
        "view_alerts",
        "view_audit",
        "verify_audit",
        "view_reports",
    },
    "analyst": {
        "view_dashboard",
        "view_files",
        "view_events",
        "view_alerts",
        "view_audit",
        "verify_audit",
        "view_reports",
        "manage_alerts",
        "run_integrity_scan",
        "update_baseline",
        "manage_files",
        "quarantine_files",
        "export_reports",
    },
    "admin": {
        "view_dashboard",
        "view_files",
        "view_events",
        "view_alerts",
        "view_audit",
        "verify_audit",
        "view_reports",
        "manage_alerts",
        "run_integrity_scan",
        "update_baseline",
        "manage_files",
        "quarantine_files",
        "export_reports",
        "manage_rules",
        "manage_users",
    },
}


def hash_password(password: str) -> str:
    """Hash a password using bcrypt (primary) or scrypt fallback when bcrypt is unavailable."""
    if HAS_BCRYPT and bcrypt is not None:
        hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12))
        return hashed.decode("utf-8")

    logger.warning("bcrypt package not installed; using hashlib.scrypt fallback.")
    salt = os.urandom(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1)
    return f"scrypt${salt.hex()}${derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored bcrypt or scrypt hash."""
    if not password or not stored_hash:
        return False

    if stored_hash.startswith(("$2a$", "$2b$", "$2y$")):
        if not HAS_BCRYPT or bcrypt is None:
            raise RuntimeError("bcrypt package is required to verify bcrypt hashes.")
        return bool(bcrypt.checkpw(password.encode("utf-8"), stored_hash.encode("utf-8")))

    if stored_hash.startswith("scrypt$"):
        parts = stored_hash.split("$")
        if len(parts) != 3:
            return False
        salt = bytes.fromhex(parts[1])
        expected = bytes.fromhex(parts[2])
        actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1)
        return hmac.compare_digest(actual, expected)

    return False


def validate_password_strength(password: str) -> tuple[bool, str]:
    """Enforce baseline password policy: >=8 chars, uppercase, lowercase, digit."""
    if len(password) < 8:
        return False, "Нууц үг хамгийн багадаа 8 тэмдэгт байх ёстой."
    if not re.search(r"[A-Z]", password):
        return False, "Нууц үгэнд дор хаяж 1 том үсэг орох ёстой."
    if not re.search(r"[a-z]", password):
        return False, "Нууц үгэнд дор хаяж 1 жижиг үсэг орох ёстой."
    if not re.search(r"\d", password):
        return False, "Нууц үгэнд дор хаяж 1 тоо орох ёстой."
    return True, "OK"


def has_permission(role: str, permission: str) -> bool:
    """Return True if the given role grants the requested permission."""
    return permission in ROLE_PERMISSIONS.get(role, set())


def safe_resolve_under(base_dir: Path, relative_path: str) -> Path:
    """Resolve a user-supplied path strictly under base_dir, rejecting traversal attempts."""
    if not relative_path or "\x00" in relative_path:
        raise ValueError("Invalid empty or null-byte file path.")

    norm = relative_path.replace("\\", "/")
    if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm) or Path(relative_path).is_absolute():
        raise ValueError("Absolute paths are not permitted.")

    base_resolved = base_dir.resolve()
    candidate = (base_resolved / norm).resolve()
    if not candidate.is_relative_to(base_resolved):
        raise ValueError("Path traversal detected outside sandbox directory.")
    if candidate == base_resolved:
        raise ValueError("Target must be a file or subdirectory inside sandbox.")
    return candidate


def compute_sha256(file_path: Path, chunk_size: int = 65536) -> str | None:
    """Compute SHA-256 digest of a file using streaming chunks."""
    if not file_path.exists() or not file_path.is_file():
        return None
    digest = hashlib.sha256()
    try:
        with file_path.open("rb") as fh:
            while True:
                chunk = fh.read(chunk_size)
                if not chunk:
                    break
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def inspect_magic_bytes(file_path: Path) -> tuple[bool, str | None]:
    """Detect disguised executables or scripts inside non-executable file extensions."""
    if not file_path.exists() or not file_path.is_file():
        return False, None

    ext = file_path.suffix.lower()
    benign_non_exec = {".txt", ".md", ".csv", ".json", ".log", ".pdf", ".png", ".jpg", ".jpeg", ".yaml", ".yml"}
    if ext not in benign_non_exec:
        return False, None

    try:
        with file_path.open("rb") as fh:
            header = fh.read(16)
    except OSError:
        return False, None

    if not header:
        return False, None

    if header.startswith(b"MZ"):
        return True, f"Windows PE (MZ) гүйцэтгэх файл {ext} өргөтгөлөөр нуугдсан байна"
    if header.startswith(b"\x7fELF"):
        return True, f"Linux ELF гүйцэтгэх файл {ext} өргөтгөлөөр нуугдсан байна"
    if header.startswith(b"#!") and ext in {".png", ".jpg", ".jpeg", ".pdf", ".csv", ".json"}:
        return True, f"Скрипт (#!) толгой {ext} өргөтгөлтэй файлд илэрлээ"
    if ext == ".pdf" and not header.startswith(b"%PDF"):
        return True, "PDF толгой (%PDF) таарахгүй байна"
    if ext == ".png" and not header.startswith(b"\x89PNG\r\n\x1a\n"):
        return True, "PNG толгой буруу байна"
    return False, None


def compute_audit_entry_hash(
    prev_hash: str,
    timestamp_iso: str,
    actor_username: str,
    actor_role: str,
    ip_address: str,
    action: str,
    target: str,
    status: str,
    details: str,
) -> str:
    """Create a deterministic SHA-256 chain link for tamper-evident audit logging."""
    payload = "|".join(
        [
            prev_hash or "GENESIS",
            timestamp_iso,
            actor_username,
            actor_role,
            ip_address,
            action,
            target,
            status,
            details,
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def sign_agent_payload(token: str, timestamp_str: str, body_bytes: bytes) -> str:
    """Compute HMAC-SHA256 request signature for agent-to-server integrity."""
    mac = hmac.new(token.encode("utf-8"), digestmod=hashlib.sha256)
    mac.update(timestamp_str.encode("utf-8"))
    mac.update(b".")
    mac.update(body_bytes)
    return mac.hexdigest()


def verify_agent_request(
    token_header: str,
    sig_header: str,
    ts_header: str,
    body_bytes: bytes,
    expected_token: str,
) -> bool:
    """Verify agent authentication token and optional HMAC signature in constant time."""
    if not expected_token or not token_header:
        return False
    if not hmac.compare_digest(token_header, expected_token):
        return False
    if sig_header:
        expected_sig = sign_agent_payload(expected_token, ts_header or "", body_bytes)
        if not hmac.compare_digest(sig_header, expected_sig):
            return False
    return True


def normalize_relative_path(path_value: str) -> str:
    """Normalize slash formatting for consistent cross-platform baseline lookups."""
    norm = path_value.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def sanitize_allowed_extensions(exts: Iterable[str]) -> list[str]:
    """Normalize extension filters to lowercase with leading dot."""
    result: list[str] = []
    for item in exts:
        clean = item.strip().lower()
        if clean and not clean.startswith("."):
            clean = f".{clean}"
        if clean and clean not in result:
            result.append(clean)
    return result
