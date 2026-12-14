"""Core package for SecFileGuard system file monitoring and security platform."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = BASE_DIR / "config.json"


def load_config(config_path: str | Path | None = None) -> dict[str, Any]:
    """Load configuration from JSON file with environment overrides."""
    path = Path(config_path) if config_path else Path(os.environ.get("SECMON_CONFIG", DEFAULT_CONFIG_PATH))
    if not path.is_absolute():
        path = BASE_DIR / path

    with path.open("r", encoding="utf-8") as fh:
        cfg: dict[str, Any] = json.load(fh)

    # Environment variable overrides for cross-platform & Docker portability
    server_cfg = cfg.setdefault("server", {})
    agent_cfg = cfg.setdefault("agent", {})
    logging_cfg = cfg.setdefault("logging", {})

    if os.environ.get("SERVER_HOST"):
        server_cfg["host"] = os.environ["SERVER_HOST"]
    if os.environ.get("SERVER_PORT"):
        server_cfg["port"] = int(os.environ["SERVER_PORT"])
    if os.environ.get("SECMON_USE_HTTPS"):
        server_cfg["use_https"] = os.environ["SECMON_USE_HTTPS"].lower() in {"1", "true", "yes"}
    if os.environ.get("SECMON_DB_PATH"):
        server_cfg["database_path"] = os.environ["SECMON_DB_PATH"]
    if os.environ.get("SECMON_CERT_FILE"):
        server_cfg["cert_file"] = os.environ["SECMON_CERT_FILE"]
    if os.environ.get("SECMON_KEY_FILE"):
        server_cfg["key_file"] = os.environ["SECMON_KEY_FILE"]

    if os.environ.get("SECMON_AGENT_ID"):
        agent_cfg["agent_id"] = os.environ["SECMON_AGENT_ID"]
    if os.environ.get("SECMON_SERVER_URL"):
        agent_cfg["server_url"] = os.environ["SECMON_SERVER_URL"]
    if os.environ.get("WATCH_DIR"):
        agent_cfg["watch_dir"] = os.environ["WATCH_DIR"]
    if os.environ.get("QUARANTINE_DIR"):
        agent_cfg["quarantine_dir"] = os.environ["QUARANTINE_DIR"]
    if os.environ.get("OBSERVER_MODE"):
        agent_cfg["observer_mode"] = os.environ["OBSERVER_MODE"]
    if os.environ.get("TLS_VERIFY"):
        val = os.environ["TLS_VERIFY"].strip().lower()
        agent_cfg["tls_verify"] = val in {"1", "true", "yes"}

    if os.environ.get("LOGS_DIR"):
        logging_cfg["logs_dir"] = os.environ["LOGS_DIR"]
    if os.environ.get("REPORTS_DIR"):
        logging_cfg["reports_dir"] = os.environ["REPORTS_DIR"]

    return cfg


def resolve_project_path(raw_path: str | Path, base_dir: Path = BASE_DIR) -> Path:
    """Resolve relative paths against project root while keeping absolute paths intact."""
    p = Path(raw_path)
    return p if p.is_absolute() else (base_dir / p)


def save_config(cfg: dict[str, Any], config_path: str | Path | None = None) -> None:
    """Persist configuration updates cleanly to config.json."""
    path = Path(config_path) if config_path else Path(os.environ.get("SECMON_CONFIG", DEFAULT_CONFIG_PATH))
    if not path.is_absolute():
        path = BASE_DIR / path
    with path.open("w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2, ensure_ascii=False)
