"""SecFileGuard — Cross-Platform Watchdog File Monitoring Agent."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import logging
import os
import platform
import queue
import signal
import sys
import threading
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

import requests
import urllib3
from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer
from watchdog.observers.polling import PollingObserver

from secmon import BASE_DIR, load_config, resolve_project_path
from secmon.certs import get_or_create_secret
from secmon.security import (
    compute_sha256,
    inspect_magic_bytes,
    normalize_relative_path,
    sign_agent_payload,
)


def is_running_in_container() -> bool:
    """Detect whether the agent is executing inside a Docker/OCI container."""
    if os.environ.get("RUNNING_IN_DOCKER", "").lower() in {"1", "true", "yes"}:
        return True
    return Path("/.dockerenv").exists()


def select_observer(mode: str, poll_interval: float) -> tuple[Any, str]:
    """Select native OS backend or PollingObserver for Docker host-bind reliability."""
    normalized = (mode or "auto").lower().strip()
    if normalized == "polling" or (normalized == "auto" and is_running_in_container()):
        return PollingObserver(timeout=poll_interval), f"PollingObserver({poll_interval}s)"

    sys_name = platform.system()
    backend_map = {
        "Windows": "ReadDirectoryChangesW",
        "Linux": "inotify",
        "Darwin": "FSEvents",
    }
    return Observer(), backend_map.get(sys_name, "NativeObserver")


class QueuedWatchdogHandler(FileSystemEventHandler):
    """Non-blocking Watchdog event handler that pushes events onto a thread-safe queue."""

    def __init__(self, event_queue: queue.Queue[dict[str, Any]], watch_dir: Path, ignored_patterns: list[str]) -> None:
        super().__init__()
        self.event_queue = event_queue
        self.watch_dir = watch_dir.resolve()
        self.ignored_patterns = [p.lower() for p in ignored_patterns]

    def _should_ignore(self, path_str: str) -> bool:
        low = path_str.lower()
        name = Path(path_str).name.lower()
        return any(pat in low or pat in name for pat in self.ignored_patterns)

    def _rel_path(self, path_str: str) -> str | None:
        try:
            rel = Path(path_str).resolve().relative_to(self.watch_dir)
            return normalize_relative_path(str(rel))
        except Exception:
            return None

    def _enqueue(self, event_type: str, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        if self._should_ignore(event.src_path):
            return
        rel_src = self._rel_path(event.src_path)
        if not rel_src:
            return
        rel_dest = self._rel_path(getattr(event, "dest_path", "")) if hasattr(event, "dest_path") else None
        self.event_queue.put(
            {
                "event_type": event_type,
                "src_path": event.src_path,
                "relative_path": rel_src,
                "dest_path": rel_dest,
                "queued_at": time.monotonic(),
            }
        )

    def on_created(self, event: FileSystemEvent) -> None:
        self._enqueue("created", event)

    def on_modified(self, event: FileSystemEvent) -> None:
        self._enqueue("modified", event)

    def on_deleted(self, event: FileSystemEvent) -> None:
        self._enqueue("deleted", event)

    def on_moved(self, event: FileSystemEvent) -> None:
        self._enqueue("moved", event)


class FileMonitorAgent:
    """Client-server monitoring agent with debouncing, SHA-256 hashing, and offline buffer."""

    def __init__(
        self,
        cfg: dict[str, Any],
        *,
        server_url: str | None = None,
        watch_dir: Path | None = None,
        token: str | None = None,
        observer_mode: str | None = None,
    ) -> None:
        self.cfg = cfg
        agent_cfg = cfg["agent"]
        det_cfg = cfg["detection"]
        log_cfg = cfg["logging"]
        srv_cfg = cfg["server"]

        self.agent_id = agent_cfg.get("agent_id", "agent-local-01")
        self.server_url = (server_url or agent_cfg.get("server_url", "https://127.0.0.1:8443")).rstrip("/")
        self.watch_dir = (watch_dir or resolve_project_path(agent_cfg.get("watch_dir", "watched"))).resolve()
        self.watch_dir.mkdir(parents=True, exist_ok=True)

        self.logs_dir = resolve_project_path(log_cfg.get("logs_dir", "logs"))
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        self.buffer_file = resolve_project_path(agent_cfg.get("buffer_file", "logs/agent_buffer.jsonl"))
        self.buffer_file.parent.mkdir(parents=True, exist_ok=True)

        cert_path = resolve_project_path(srv_cfg.get("cert_file", "certs/server.crt"))
        token_path = cert_path.parent / "agent_token.key"
        self.token = token or self._wait_for_token(token_path)

        tls_verify_cfg = agent_cfg.get("tls_verify", False)
        if tls_verify_cfg and cert_path.exists():
            self.tls_verify: bool | str = str(cert_path)
        elif isinstance(tls_verify_cfg, str):
            self.tls_verify = tls_verify_cfg
        else:
            self.tls_verify = False
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        self.poll_interval = float(agent_cfg.get("poll_interval_seconds", 1.0))
        self.debounce_seconds = float(agent_cfg.get("debounce_seconds", 0.5))
        self.heartbeat_interval = float(agent_cfg.get("heartbeat_interval_seconds", 15))
        self.request_timeout = float(agent_cfg.get("request_timeout_seconds", 5))
        self.retry_attempts = int(agent_cfg.get("retry_attempts", 3))
        self.ignored_patterns = list(det_cfg.get("ignored_patterns", []))
        self.observer_mode = observer_mode or agent_cfg.get("observer_mode", "auto")

        self.logger = self._build_logger(
            self.logs_dir / "agent.log",
            int(log_cfg.get("max_log_bytes", 5 * 1024 * 1024)),
            int(log_cfg.get("backup_count", 5)),
        )

        self.event_queue: queue.Queue[dict[str, Any]] = queue.Queue()
        self.known_hashes: dict[str, str | None] = {}
        self._last_emitted: dict[tuple[str, str], float] = {}
        self._stop_event = threading.Event()
        self._http = requests.Session()
        self._observer, self.observer_name = select_observer(self.observer_mode, self.poll_interval)

    @staticmethod
    def _wait_for_token(token_path: Path, timeout_sec: int = 20) -> str:
        env_tok = os.environ.get("SECMON_AGENT_TOKEN", "").strip()
        if env_tok:
            return env_tok
        deadline = time.monotonic() + timeout_sec
        while time.monotonic() < deadline:
            if token_path.exists():
                val = token_path.read_text(encoding="utf-8").strip()
                if val:
                    return val
            time.sleep(0.5)
        return get_or_create_secret("SECMON_AGENT_TOKEN", token_path)

    @staticmethod
    def _build_logger(log_file: Path, max_bytes: int, backup_count: int) -> logging.Logger:
        lgr = logging.getLogger("secmon.agent")
        lgr.setLevel(logging.INFO)
        lgr.handlers.clear()
        fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
        fh = RotatingFileHandler(log_file, maxBytes=max_bytes, backupCount=backup_count, encoding="utf-8")
        fh.setFormatter(fmt)
        sh = logging.StreamHandler()
        sh.setFormatter(fmt)
        lgr.addHandler(fh)
        lgr.addHandler(sh)
        return lgr

    def _post_signed(self, endpoint: str, payload: dict[str, Any]) -> bool:
        body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        ts_str = str(int(time.time()))
        sig = sign_agent_payload(self.token, ts_str, body_bytes)
        headers = {
            "Content-Type": "application/json",
            "X-Agent-Token": self.token,
            "X-Agent-Timestamp": ts_str,
            "X-Agent-Signature": sig,
        }
        url = f"{self.server_url}{endpoint}"
        for attempt in range(self.retry_attempts):
            try:
                resp = self._http.post(
                    url,
                    data=body_bytes,
                    headers=headers,
                    timeout=self.request_timeout,
                    verify=self.tls_verify,
                )
                if 200 <= resp.status_code < 300:
                    return True
                self.logger.warning("Server returned %s on %s: %s", resp.status_code, endpoint, resp.text[:200])
                if 400 <= resp.status_code < 500:
                    return False
            except requests.RequestException as exc:
                self.logger.warning(
                    "Connection attempt %s/%s to %s failed: %s",
                    attempt + 1,
                    self.retry_attempts,
                    url,
                    exc,
                )
            if attempt < self.retry_attempts - 1:
                time.sleep(min(2 ** attempt, 4))
        return False

    def _buffer_event(self, payload: dict[str, Any]) -> None:
        with self.buffer_file.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, ensure_ascii=False) + "\n")

    def flush_buffered_events(self) -> int:
        if not self.buffer_file.exists():
            return 0
        lines = [ln.strip() for ln in self.buffer_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if not lines:
            return 0

        remaining: list[str] = []
        flushed = 0
        for idx, line in enumerate(lines):
            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                continue
            if self._post_signed("/api/agent/events", payload):
                flushed += 1
            else:
                remaining = lines[idx:]
                break

        if remaining:
            self.buffer_file.write_text("\n".join(remaining) + "\n", encoding="utf-8")
        else:
            self.buffer_file.unlink(missing_ok=True)
        if flushed:
            self.logger.info("Flushed %s buffered offline event(s) to server.", flushed)
        return flushed

    def scan_initial_state(self) -> None:
        snapshot: list[dict[str, Any]] = []
        self.known_hashes.clear()
        for fp in sorted(self.watch_dir.rglob("*")):
            if not fp.is_file():
                continue
            rel = normalize_relative_path(str(fp.relative_to(self.watch_dir)))
            if any(pat.lower() in rel.lower() for pat in self.ignored_patterns):
                continue
            digest = compute_sha256(fp)
            magic_bad, magic_msg = inspect_magic_bytes(fp)
            self.known_hashes[rel] = digest
            snapshot.append(
                {
                    "relative_path": rel,
                    "sha256_hash": digest,
                    "file_size": fp.stat().st_size,
                    "magic_suspicious": magic_bad,
                    "magic_reason": magic_msg,
                }
            )
        self._post_signed("/api/agent/sync", {"agent_id": self.agent_id, "files": snapshot})
        self.logger.info("Initial directory sync complete: %s file(s) indexed.", len(snapshot))

    def send_heartbeat(self) -> None:
        payload = {
            "agent_id": self.agent_id,
            "hostname": platform.node(),
            "os_info": f"{platform.system()} {platform.release()}",
            "python_version": platform.python_version(),
            "observer_backend": self.observer_name,
            "watch_dir": str(self.watch_dir),
            "queue_depth": self.event_queue.qsize(),
            "monitored_count": len(self.known_hashes),
            "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
        }
        if self._post_signed("/api/agent/heartbeat", payload):
            self.flush_buffered_events()

    def _build_event_payload(self, raw_event: dict[str, Any]) -> dict[str, Any] | None:
        ev_type = raw_event["event_type"]
        rel = raw_event["relative_path"]
        src_path = Path(raw_event["src_path"])
        dest_rel = raw_event.get("dest_path")

        now_m = time.monotonic()
        dedup_key = (ev_type, rel)
        prev_time = self._last_emitted.get(dedup_key, 0.0)
        if now_m - prev_time < self.debounce_seconds:
            return None
        self._last_emitted[dedup_key] = now_m

        sha_before = self.known_hashes.get(rel)
        sha_after: str | None = None
        file_size = 0
        magic_bad = False
        magic_msg: str | None = None

        if ev_type in {"created", "modified"}:
            # Brief settle wait so writers flush file content cleanly
            time.sleep(0.05)
            if src_path.exists() and src_path.is_file():
                sha_after = compute_sha256(src_path)
                file_size = src_path.stat().st_size
                magic_bad, magic_msg = inspect_magic_bytes(src_path)
                # Suppress no-op duplicate modified events where hash did not change
                if ev_type == "modified" and sha_before and sha_after == sha_before:
                    return None
                self.known_hashes[rel] = sha_after
        elif ev_type == "deleted":
            self.known_hashes.pop(rel, None)
        elif ev_type == "moved":
            self.known_hashes.pop(rel, None)
            if dest_rel:
                dest_path = self.watch_dir / dest_rel
                if dest_path.exists() and dest_path.is_file():
                    sha_after = compute_sha256(dest_path)
                    file_size = dest_path.stat().st_size
                    self.known_hashes[dest_rel] = sha_after

        return {
            "agent_id": self.agent_id,
            "event_type": ev_type,
            "relative_path": rel,
            "dest_path": dest_rel,
            "sha256_before": sha_before,
            "sha256_after": sha_after,
            "file_size": file_size,
            "magic_suspicious": magic_bad,
            "magic_reason": magic_msg,
        }

    def _worker_loop(self) -> None:
        while not self._stop_event.is_set() or not self.event_queue.empty():
            try:
                raw_event = self.event_queue.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                payload = self._build_event_payload(raw_event)
                if payload:
                    if self._post_signed("/api/agent/events", payload):
                        self.logger.info(
                            "Sent event: %s -> %s",
                            payload["event_type"],
                            payload["relative_path"],
                        )
                    else:
                        self._buffer_event(payload)
                        self.logger.warning(
                            "Server unreachable; buffered event offline: %s -> %s",
                            payload["event_type"],
                            payload["relative_path"],
                        )
            except Exception as exc:
                self.logger.exception("Error processing queued file event: %s", exc)
            finally:
                self.event_queue.task_done()

    def _heartbeat_loop(self) -> None:
        while not self._stop_event.is_set():
            self.send_heartbeat()
            self._stop_event.wait(self.heartbeat_interval)

    def start(self) -> None:
        self.logger.info(
            "Starting SecFileGuard Agent '%s' watching '%s' using %s -> %s",
            self.agent_id,
            self.watch_dir,
            self.observer_name,
            self.server_url,
        )
        # Wait briefly if server is starting concurrently in Docker Compose
        for _ in range(10):
            try:
                r = self._http.get(f"{self.server_url}/health", timeout=2, verify=self.tls_verify)
                if r.status_code == 200:
                    break
            except requests.RequestException:
                time.sleep(1)

        self.scan_initial_state()

        handler = QueuedWatchdogHandler(self.event_queue, self.watch_dir, self.ignored_patterns)
        self._observer.schedule(handler, str(self.watch_dir), recursive=True)
        self._observer.start()

        self._worker_thread = threading.Thread(target=self._worker_loop, daemon=True)
        self._hb_thread = threading.Thread(target=self._heartbeat_loop, daemon=True)
        self._worker_thread.start()
        self._hb_thread.start()

    def stop(self) -> None:
        self.logger.info("Stopping Watchdog agent cleanly...")
        self._stop_event.set()
        self._observer.stop()
        self._observer.join(timeout=5)
        if hasattr(self, "_worker_thread"):
            self._worker_thread.join(timeout=5)
        self._http.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="SecFileGuard Watchdog File Monitoring Agent")
    parser.add_argument("--server", help="Server base URL (e.g. https://127.0.0.1:8443)")
    parser.add_argument("--watch", help="Directory path to monitor")
    parser.add_argument("--token", help="Agent authentication token")
    parser.add_argument("--observer", choices=["auto", "native", "polling"], help="Watchdog observer backend")
    args = parser.parse_args()

    cfg = load_config()
    agent = FileMonitorAgent(
        cfg,
        server_url=args.server,
        watch_dir=Path(args.watch) if args.watch else None,
        token=args.token,
        observer_mode=args.observer,
    )

    def _handle_signal(_sig, _frame):
        agent.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    agent.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        agent.stop()


if __name__ == "__main__":
    main()
