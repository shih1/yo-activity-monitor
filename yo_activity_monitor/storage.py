"""JSONL daily log storage, retention pruning, and daemon state management."""

from __future__ import annotations

import json
import os
import re
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

DEFAULT_LOG_DIR = Path(
    os.environ.get("YO_ACTIVITY_MONITOR_DIR", "~/.local/share/yo-activity-monitor")
).expanduser()

LOG_FILE_PREFIX = "activity-"
LOG_FILE_SUFFIX = ".jsonl"
_LOG_DATE_RE = re.compile(r"^activity-(\d{4}-\d{2}-\d{2})\.jsonl$")


def ensure_log_dir(log_dir: Path) -> Path:
    log_dir.mkdir(parents=True, exist_ok=True)
    return log_dir


def log_path_for_date(log_dir: Path, dt: datetime | None = None) -> Path:
    d = (dt or datetime.now().astimezone()).strftime("%Y-%m-%d")
    return log_dir / f"{LOG_FILE_PREFIX}{d}{LOG_FILE_SUFFIX}"


def append_record(log_dir: Path, record: dict[str, Any]) -> Path:
    ensure_log_dir(log_dir)
    path = log_path_for_date(log_dir)
    line = json.dumps(record, separators=(",", ":"), ensure_ascii=False)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")
        fh.flush()
    return path


def prune_old_logs(log_dir: Path, retention_days: int) -> list[Path]:
    """Remove daily JSONL files older than `retention_days`."""
    if retention_days <= 0 or not log_dir.exists():
        return []
    cutoff = (datetime.now().astimezone() - timedelta(days=retention_days)).date()
    removed: list[Path] = []
    for entry in log_dir.iterdir():
        m = _LOG_DATE_RE.match(entry.name)
        if not m:
            continue
        try:
            file_date = datetime.strptime(m.group(1), "%Y-%m-%d").date()
        except ValueError:
            continue
        if file_date < cutoff:
            try:
                entry.unlink()
                removed.append(entry)
            except OSError:
                pass
    return removed


def list_log_files(log_dir: Path) -> list[Path]:
    if not log_dir.exists():
        return []
    files = [p for p in log_dir.iterdir() if _LOG_DATE_RE.match(p.name)]
    return sorted(files)


_REL_DURATION_RE = re.compile(r"^(\d+(?:\.\d+)?)\s*([smhdw])$", re.IGNORECASE)


def parse_since(spec: str | None, now: float | None = None) -> float | None:
    """Parse `--since` specification like '30m', '2h', '7d', 'today', or ISO date."""
    if not spec:
        return None
    s = spec.strip()
    if not s or s.lower() == "all":
        return None
    now_ts = time.time() if now is None else now
    if s.lower() == "today":
        local_now = datetime.fromtimestamp(now_ts).astimezone()
        midnight = local_now.replace(hour=0, minute=0, second=0, microsecond=0)
        return midnight.timestamp()

    m = _REL_DURATION_RE.match(s)
    if m:
        val = float(m.group(1))
        unit = m.group(2).lower()
        mult = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[unit]
        return now_ts - val * mult

    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.astimezone()
        return dt.timestamp()
    except ValueError as exc:
        raise ValueError(
            f"Invalid --since value {spec!r}. Use e.g. '30m', '2h', '7d', 'today', or 'YYYY-MM-DD'."
        ) from exc


def load_records(
    log_dir: Path,
    since_epoch: float | None = None,
    file_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Load JSONL records from a specific file or all relevant daily logs."""
    if file_path is not None:
        paths = [file_path] if file_path.exists() else []
    else:
        paths = list_log_files(log_dir)
        if since_epoch is not None:
            cutoff_date = datetime.fromtimestamp(since_epoch).astimezone().date()
            filtered: list[Path] = []
            for p in paths:
                m = _LOG_DATE_RE.match(p.name)
                if not m:
                    continue
                fdate = datetime.strptime(m.group(1), "%Y-%m-%d").date()
                if fdate >= cutoff_date - timedelta(days=1):
                    filtered.append(p)
            paths = filtered

    records: list[dict[str, Any]] = []
    for p in paths:
        try:
            with p.open("r", encoding="utf-8") as fh:
                for raw_line in fh:
                    line = raw_line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(rec, dict):
                        continue
                    if since_epoch is not None:
                        ep = rec.get("epoch")
                        if ep is not None and ep < since_epoch:
                            continue
                    records.append(rec)
        except OSError:
            continue
    return records


def daemon_state_path(log_dir: Path) -> Path:
    return log_dir / "daemon.json"


def daemon_log_path(log_dir: Path) -> Path:
    return log_dir / "daemon.log"


def is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def read_daemon_state(log_dir: Path) -> dict[str, Any] | None:
    path = daemon_state_path(log_dir)
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return None


def write_daemon_state(log_dir: Path, state: dict[str, Any]) -> None:
    ensure_log_dir(log_dir)
    path = daemon_state_path(log_dir)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def clear_daemon_state(log_dir: Path, expected_pid: int | None = None) -> None:
    path = daemon_state_path(log_dir)
    if not path.exists():
        return
    if expected_pid is not None:
        state = read_daemon_state(log_dir)
        if state and state.get("pid") != expected_pid:
            return
    try:
        path.unlink()
    except OSError:
        pass
