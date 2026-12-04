# yo-activity-monitor

Ultra-lightweight macOS activity logger and slowdown diagnostician (Python 3 stdlib only, no `sudo`, no `top`, no Electron).

Logs compact daily JSONL snapshots (`~/.local/share/yo-activity-monitor/activity-YYYY-MM-DD.jsonl`) capturing the exact signals that explain macOS slowdowns:

- **CPU** (exact Mach `host_statistics` user/sys/idle % + 1m/5m/15m load average)
- **Memory Pressure & Swap Thrash** (`memory_pressure -Q` free %, wired/active/compressor GB, swap used, and **swap-ins/swap-outs per second**)
- **Processes & App Rollups** (top CPU & RSS processes, uninterruptible `U` stuck processes, and multi-process app totals rolled up by `.app` bundle)
- **Thermal Throttling & Disk Free Space** (`pmset -g therm`, root filesystem free GB)
- **Automatic Slowdown Alerts & Episode Detection**

## Quick Start

```bash
# 1. Inspect what is happening right now
yo-activity-monitor snapshot

# 2. Start the background logger (samples every 5s, rotates daily, keeps 14 days)
yo-activity-monitor start

# 3. Whenever you feel a lag spike, drop a marker in the log
yo-activity-monitor mark "beachball switching tabs"

# 4. Diagnose slowdowns from the log
yo-activity-monitor report --since 2h
yo-activity-monitor tail -n 30 --alerts-only
yo-activity-monitor tail -f

# 5. Manage the background logger
yo-activity-monitor status
yo-activity-monitor stop

# Optional: auto-start at login via macOS LaunchAgent
yo-activity-monitor boot-on
yo-activity-monitor boot-off
```

## Alert Thresholds

| Alert | Warn | Critical | Meaning |
| :--- | :--- | :--- | :--- |
| `CRITICAL_MEM_PRESSURE` / `LOW_MEM_FREE` | `<= 20%` free | `<= 10%` free | macOS memory pressure is starved |
| `HIGH_SWAP` | `>= 4 GB` | `>= 8 GB` | Heavy swapfile usage |
| `SWAP_THRASH` | `>= 500 pg/s` | `>= 2000 pg/s` | Active paging/thrashing to SSD |
| `HIGH_CPU` | `>= 85%` | `>= 95%` | CPU saturated |
| `HIGH_SYS_CPU` | `>= 40%` | `>= 55%` | Heavy kernel/VM/IO overhead |
| `HIGH_LOAD` | `>= 2x cores` | `>= 3x cores` | Severe runnable queue backlog |
| `STUCK_PROCS` | `>= 3` | `>= 8` | Processes blocked in uninterruptible (`U`) state |
| `THERMAL_THROTTLE` | `< 100%` | `<= 70%` | macOS reduced CPU speed limit |
| `LOW_DISK` | `< 10 GB` | `< 5 GB` | Root volume too full for swap expansion |

## Environment

- `YO_ACTIVITY_MONITOR_DIR`: override default log directory (`~/.local/share/yo-activity-monitor`)
