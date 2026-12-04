"""CLI entrypoint for yo-activity-monitor."""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from . import __version__
from .analyzer import analyze_records, format_report, format_sample_line, format_snapshot
from .collector import ActivityCollector
from .storage import (
    DEFAULT_LOG_DIR,
    append_record,
    clear_daemon_state,
    daemon_log_path,
    ensure_log_dir,
    is_pid_alive,
    list_log_files,
    load_records,
    log_path_for_date,
    parse_since,
    prune_old_logs,
    read_daemon_state,
    write_daemon_state,
)

LAUNCH_AGENT_LABEL = "com.yoshih.yo-activity-monitor"
LAUNCH_AGENT_PATH = Path.home() / "Library" / "LaunchAgents" / f"{LAUNCH_AGENT_LABEL}.plist"


def _run_loop(
    log_dir: Path,
    interval: float,
    top_n: int,
    retention_days: int,
    print_lines: bool,
    once: bool,
    is_daemon: bool,
) -> int:
    ensure_log_dir(log_dir)
    collector = ActivityCollector(top_n=top_n)
    stop_flag = False

    def handle_signal(signum: int, _frame: Any) -> None:
        nonlocal stop_flag
        stop_flag = True

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    if is_daemon:
        write_daemon_state(
            log_dir,
            {
                "pid": os.getpid(),
                "started_at": datetime.now().astimezone().isoformat(timespec="seconds"),
                "interval": interval,
                "top_n": top_n,
                "retention_days": retention_days,
                "log_dir": str(log_dir),
            },
        )

    last_prune_day = ""
    try:
        while not stop_flag:
            t0 = time.monotonic()
            sample = collector.collect(one_shot=once)
            append_record(log_dir, sample)

            today_key = sample["ts"][:10]
            if today_key != last_prune_day:
                prune_old_logs(log_dir, retention_days)
                last_prune_day = today_key

            if print_lines:
                print(format_sample_line(sample), flush=True)

            if once:
                break

            # Sleep in short slices so SIGTERM/SIGINT exits promptly
            remaining = interval - (time.monotonic() - t0)
            while remaining > 0 and not stop_flag:
                time.sleep(min(0.25, remaining))
                remaining = interval - (time.monotonic() - t0)
    finally:
        if is_daemon:
            clear_daemon_state(log_dir, expected_pid=os.getpid())
    return 0


def cmd_start(args: argparse.Namespace) -> int:
    log_dir = Path(args.log_dir).expanduser()
    ensure_log_dir(log_dir)
    state = read_daemon_state(log_dir)
    if state and is_pid_alive(int(state.get("pid", -1))):
        print(
            f"yo-activity-monitor is already running (PID {state['pid']}, "
            f"interval={state.get('interval')}s, log_dir={log_dir})."
        )
        return 0

    clear_daemon_state(log_dir)
    dlog = daemon_log_path(log_dir)
    env = os.environ.copy()
    project_root = str(Path(__file__).resolve().parent.parent)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{project_root}:{existing_pp}" if existing_pp else project_root

    cmd = [
        sys.executable,
        "-m",
        "yo_activity_monitor",
        "--log-dir",
        str(log_dir),
        "_daemon",
        "--interval",
        str(args.interval),
        "--top",
        str(args.top),
        "--retention-days",
        str(args.retention_days),
    ]
    with dlog.open("a", encoding="utf-8") as err_fh:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=err_fh,
            stderr=err_fh,
            start_new_session=True,
            env=env,
        )

    # Wait briefly to verify clean startup
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        st = read_daemon_state(log_dir)
        if st and st.get("pid") == proc.pid and is_pid_alive(proc.pid):
            print(
                f"Started yo-activity-monitor (PID {proc.pid}, interval={args.interval}s).\n"
                f"Logging to: {log_path_for_date(log_dir)}"
            )
            return 0
        if proc.poll() is not None:
            print(f"Daemon exited prematurely (code {proc.returncode}). Check {dlog}", file=sys.stderr)
            return 1
        time.sleep(0.1)

    if is_pid_alive(proc.pid):
        print(f"Started yo-activity-monitor (PID {proc.pid}). Logging to: {log_path_for_date(log_dir)}")
        return 0
    print(f"Failed to start daemon. Check {dlog}", file=sys.stderr)
    return 1


def cmd_stop(args: argparse.Namespace) -> int:
    log_dir = Path(args.log_dir).expanduser()
    state = read_daemon_state(log_dir)
    if not state:
        print("yo-activity-monitor is not running.")
        return 0
    pid = int(state.get("pid", -1))
    if not is_pid_alive(pid):
        clear_daemon_state(log_dir)
        print(f"Removed stale daemon state (PID {pid} was not running).")
        return 0

    try:
        os.kill(pid, signal.SIGTERM)
    except OSError as exc:
        print(f"Failed to stop PID {pid}: {exc}", file=sys.stderr)
        return 1

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if not is_pid_alive(pid):
            clear_daemon_state(log_dir)
            print(f"Stopped yo-activity-monitor (PID {pid}).")
            return 0
        time.sleep(0.1)

    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass
    clear_daemon_state(log_dir)
    print(f"Force-stopped yo-activity-monitor (PID {pid}).")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    log_dir = Path(args.log_dir).expanduser()
    state = read_daemon_state(log_dir)
    running = bool(state and is_pid_alive(int(state.get("pid", -1))))
    if running and state:
        print(
            f"Status   : RUNNING (PID {state['pid']}, started {state.get('started_at')}, "
            f"interval={state.get('interval')}s, retention={state.get('retention_days')}d)"
        )
    else:
        print("Status   : STOPPED")

    print(f"Log dir  : {log_dir}")
    files = list_log_files(log_dir)
    if not files:
        print("Logs     : none yet")
        return 0

    total_bytes = sum(p.stat().st_size for p in files if p.exists())
    latest = files[-1]
    records = load_records(log_dir, file_path=latest)
    print(
        f"Logs     : {len(files)} file(s), {total_bytes / (1024 * 1024):.2f} MB total "
        f"(latest: {latest.name}, {len(records)} entries)"
    )
    if records:
        print(f"Latest   : {format_sample_line(records[-1])}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    log_dir = Path(args.log_dir).expanduser()
    if not args.once:
        print(f"Logging to {log_path_for_date(log_dir)} every {args.interval}s (Ctrl-C to stop)...", flush=True)
    return _run_loop(
        log_dir=log_dir,
        interval=args.interval,
        top_n=args.top,
        retention_days=args.retention_days,
        print_lines=True,
        once=args.once,
        is_daemon=False,
    )


def cmd_snapshot(args: argparse.Namespace) -> int:
    collector = ActivityCollector(top_n=args.top)
    sample = collector.collect(one_shot=True)
    if args.log:
        log_dir = Path(args.log_dir).expanduser()
        append_record(log_dir, sample)
    if args.json:
        print(json.dumps(sample, indent=2))
    else:
        print(format_snapshot(sample))
    return 0


def cmd_mark(args: argparse.Namespace) -> int:
    log_dir = Path(args.log_dir).expanduser()
    note = " ".join(args.note).strip()
    if not note:
        print("Provide a note, e.g.: yo-activity-monitor mark 'beachball in Chrome'", file=sys.stderr)
        return 1
    now_dt = datetime.now().astimezone()
    rec = {
        "type": "mark",
        "ts": now_dt.isoformat(timespec="seconds"),
        "epoch": round(now_dt.timestamp(), 3),
        "note": note,
    }
    path = append_record(log_dir, rec)
    print(f"Marked @ {rec['ts']} in {path}: {note}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    log_dir = Path(args.log_dir).expanduser()
    file_path = Path(args.file).expanduser() if args.file else None
    try:
        since_epoch = parse_since(args.since)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    records = load_records(log_dir, since_epoch=since_epoch, file_path=file_path)
    analysis = analyze_records(records)
    if args.json:
        print(json.dumps(analysis, indent=2))
    else:
        print(format_report(analysis))
    return 0


def cmd_tail(args: argparse.Namespace) -> int:
    log_dir = Path(args.log_dir).expanduser()
    file_path = Path(args.file).expanduser() if args.file else None
    records = load_records(log_dir, file_path=file_path)
    if args.alerts_only:
        records = [
            r for r in records if r.get("type") == "mark" or r.get("severity") in ("warn", "critical")
        ]
    for r in records[-args.lines :]:
        print(format_sample_line(r))

    if not args.follow:
        return 0

    target = file_path or log_path_for_date(log_dir)
    last_size = target.stat().st_size if target.exists() else 0
    try:
        while True:
            cur_target = file_path or log_path_for_date(log_dir)
            if cur_target != target:
                target = cur_target
                last_size = 0
            if target.exists():
                size = target.stat().st_size
                if size < last_size:
                    last_size = 0
                if size > last_size:
                    with target.open("r", encoding="utf-8") as fh:
                        fh.seek(last_size)
                        for line in fh:
                            line = line.strip()
                            if not line:
                                continue
                            try:
                                rec = json.loads(line)
                            except json.JSONDecodeError:
                                continue
                            if args.alerts_only and rec.get("type") != "mark" and rec.get("severity") == "ok":
                                continue
                            print(format_sample_line(rec), flush=True)
                        last_size = fh.tell()
            time.sleep(0.5)
    except KeyboardInterrupt:
        return 0


def cmd_boot_on(args: argparse.Namespace) -> int:
    log_dir = Path(args.log_dir).expanduser()
    ensure_log_dir(log_dir)
    project_root = Path(__file__).resolve().parent.parent
    exe = project_root / "yo-activity-monitor"
    dlog = daemon_log_path(log_dir)

    plist = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{LAUNCH_AGENT_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe}</string>
    <string>--log-dir</string>
    <string>{log_dir}</string>
    <string>_daemon</string>
    <string>--interval</string>
    <string>{args.interval}</string>
    <string>--top</string>
    <string>{args.top}</string>
    <string>--retention-days</string>
    <string>{args.retention_days}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ProcessType</key>
  <string>Background</string>
  <key>StandardOutPath</key>
  <string>{dlog}</string>
  <key>StandardErrorPath</key>
  <string>{dlog}</string>
</dict>
</plist>
"""
    LAUNCH_AGENT_PATH.parent.mkdir(parents=True, exist_ok=True)
    LAUNCH_AGENT_PATH.write_text(plist, encoding="utf-8")
    uid = os.getuid()
    # Unload first if already loaded, then bootstrap
    subprocess.run(
        ["launchctl", "bootout", f"gui/{uid}/{LAUNCH_AGENT_LABEL}"],
        capture_output=True,
        check=False,
    )
    res = subprocess.run(
        ["launchctl", "bootstrap", f"gui/{uid}", str(LAUNCH_AGENT_PATH)],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        print(f"Wrote {LAUNCH_AGENT_PATH}, but launchctl returned {res.returncode}: {res.stderr.strip()}", file=sys.stderr)
        return 1
    print(f"Enabled launch-at-login via {LAUNCH_AGENT_PATH}")
    return 0


def cmd_boot_off(_args: argparse.Namespace) -> int:
    uid = os.getuid()
    subprocess.run(
        ["launchctl", "bootout", f"gui/{uid}/{LAUNCH_AGENT_LABEL}"],
        capture_output=True,
        check=False,
    )
    if LAUNCH_AGENT_PATH.exists():
        LAUNCH_AGENT_PATH.unlink()
        print(f"Removed {LAUNCH_AGENT_PATH} and unloaded LaunchAgent.")
    else:
        print("LaunchAgent was not installed.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="yo-activity-monitor",
        description="Lightweight macOS activity logger and slowdown diagnostician.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument(
        "--log-dir",
        default=str(DEFAULT_LOG_DIR),
        help=f"Directory for JSONL activity logs (default: {DEFAULT_LOG_DIR})",
    )

    sub = p.add_subparsers(dest="command", required=True)

    def add_sampling_flags(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--interval", type=float, default=5.0, help="Seconds between samples (default: 5)")
        sp.add_argument("--top", type=int, default=8, help="Top N processes/apps per sample (default: 8)")
        sp.add_argument(
            "--retention-days",
            type=int,
            default=14,
            help="Delete daily logs older than N days (default: 14, 0=keep forever)",
        )

    sp_start = sub.add_parser("start", help="Start background logging daemon")
    add_sampling_flags(sp_start)
    sp_start.set_defaults(func=cmd_start)

    sp_stop = sub.add_parser("stop", help="Stop background logging daemon")
    sp_stop.set_defaults(func=cmd_stop)

    sp_status = sub.add_parser("status", help="Show daemon and log status")
    sp_status.set_defaults(func=cmd_status)

    sp_run = sub.add_parser("run", help="Run logger in foreground")
    add_sampling_flags(sp_run)
    sp_run.add_argument("--once", action="store_true", help="Collect one sample, log it, and exit")
    sp_run.set_defaults(func=cmd_run)

    sp_snap = sub.add_parser("snapshot", help="Print a detailed diagnostic snapshot right now")
    sp_snap.add_argument("--top", type=int, default=8, help="Top N processes/apps (default: 8)")
    sp_snap.add_argument("--json", action="store_true", help="Output raw JSON")
    sp_snap.add_argument("--log", action="store_true", help="Also append this snapshot to today's log")
    sp_snap.set_defaults(func=cmd_snapshot)

    sp_mark = sub.add_parser("mark", help="Record a timestamped note in the log when you feel a slowdown")
    sp_mark.add_argument("note", nargs="+", help="Description of what slowed down")
    sp_mark.set_defaults(func=cmd_mark)

    sp_report = sub.add_parser("report", help="Analyze logged activity and diagnose slowdowns")
    sp_report.add_argument(
        "--since",
        default="24h",
        help="Time window: e.g. '30m', '2h', '24h', '7d', 'today', 'YYYY-MM-DD', 'all' (default: 24h)",
    )
    sp_report.add_argument("--file", help="Analyze a specific JSONL file instead of --log-dir")
    sp_report.add_argument("--json", action="store_true", help="Output structured JSON report")
    sp_report.set_defaults(func=cmd_report)

    sp_tail = sub.add_parser("tail", help="View recent logged samples")
    sp_tail.add_argument("-n", "--lines", type=int, default=20, help="Number of recent entries (default: 20)")
    sp_tail.add_argument("--alerts-only", action="store_true", help="Only show warn/critical samples and marks")
    sp_tail.add_argument("-f", "--follow", action="store_true", help="Follow live log updates")
    sp_tail.add_argument("--file", help="Read a specific JSONL file")
    sp_tail.set_defaults(func=cmd_tail)

    sp_boot_on = sub.add_parser("boot-on", help="Install macOS LaunchAgent to log automatically on login")
    add_sampling_flags(sp_boot_on)
    sp_boot_on.set_defaults(func=cmd_boot_on)

    sp_boot_off = sub.add_parser("boot-off", help="Remove macOS LaunchAgent")
    sp_boot_off.set_defaults(func=cmd_boot_off)

    # Internal command spawned by `start` and LaunchAgent
    sp_daemon = sub.add_parser("_daemon", help=argparse.SUPPRESS)
    add_sampling_flags(sp_daemon)
    sp_daemon.set_defaults(
        func=lambda a: _run_loop(
            log_dir=Path(a.log_dir).expanduser(),
            interval=a.interval,
            top_n=a.top,
            retention_days=a.retention_days,
            print_lines=False,
            once=False,
            is_daemon=True,
        )
    )

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
