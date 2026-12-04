"""Lightweight macOS system telemetry collector (stdlib-only, no top, no sudo)."""

from __future__ import annotations

import ctypes
import os
import re
import subprocess
import time
from datetime import datetime
from typing import Any

# Mach host_statistics constants (darwin / macOS)
_HOST_CPU_LOAD_INFO = 3
_HOST_CPU_LOAD_INFO_COUNT = 4
_UINT32_MOD = 1 << 32

_LIBC = None


def _get_libc() -> ctypes.CDLL | None:
    global _LIBC
    if _LIBC is None:
        try:
            lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
            lib.mach_host_self.restype = ctypes.c_uint32
            lib.host_statistics.argtypes = [
                ctypes.c_uint32,
                ctypes.c_int,
                ctypes.POINTER(ctypes.c_uint32),
                ctypes.POINTER(ctypes.c_uint32),
            ]
            lib.host_statistics.restype = ctypes.c_int
            _LIBC = lib
        except OSError:
            return None
    return _LIBC


def read_cpu_ticks() -> tuple[int, int, int, int] | None:
    """Return cumulative Mach CPU ticks (user, system, idle, nice)."""
    lib = _get_libc()
    if lib is None:
        return None
    buf = (ctypes.c_uint32 * _HOST_CPU_LOAD_INFO_COUNT)()
    count = ctypes.c_uint32(_HOST_CPU_LOAD_INFO_COUNT)
    kr = lib.host_statistics(
        lib.mach_host_self(), _HOST_CPU_LOAD_INFO, buf, ctypes.byref(count)
    )
    if kr != 0:
        return None
    return (int(buf[0]), int(buf[1]), int(buf[2]), int(buf[3]))


def compute_cpu_delta(
    prev: tuple[int, int, int, int] | None,
    curr: tuple[int, int, int, int] | None,
) -> dict[str, float] | None:
    """Compute CPU percentages from two Mach tick snapshots."""
    if prev is None or curr is None:
        return None
    du, ds, di, dn = ((b - a) % _UINT32_MOD for a, b in zip(prev, curr))
    total = du + ds + di + dn
    if total <= 0:
        return None
    user_pct = round(100.0 * (du + dn) / total, 1)
    sys_pct = round(100.0 * ds / total, 1)
    idle_pct = round(100.0 * di / total, 1)
    total_pct = round(100.0 * (du + ds + dn) / total, 1)
    return {
        "user_pct": user_pct,
        "sys_pct": sys_pct,
        "idle_pct": idle_pct,
        "total_pct": total_pct,
    }


def _run_cmd(cmd: list[str], timeout: float = 4.0) -> str:
    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return res.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


_PAGE_SIZE_RE = re.compile(r"page size of (\d+) bytes")
_VM_LINE_RE = re.compile(r'^"?([^":]+)"?:\s+(\d+)\.?$')


def parse_vm_stat(text: str) -> dict[str, Any]:
    """Parse macOS `vm_stat` output into MB metrics and raw VM counters."""
    page_size = 16384
    m = _PAGE_SIZE_RE.search(text)
    if m:
        page_size = int(m.group(1))

    raw: dict[str, int] = {}
    for line in text.splitlines():
        lm = _VM_LINE_RE.match(line.strip())
        if lm:
            raw[lm.group(1).strip()] = int(lm.group(2))

    def pages_to_mb(key: str) -> float:
        return round(raw.get(key, 0) * page_size / (1024 * 1024), 1)

    return {
        "page_size": page_size,
        "free_mb": pages_to_mb("Pages free"),
        "active_mb": pages_to_mb("Pages active"),
        "inactive_mb": pages_to_mb("Pages inactive"),
        "speculative_mb": pages_to_mb("Pages speculative"),
        "wired_mb": pages_to_mb("Pages wired down"),
        "purgeable_mb": pages_to_mb("Pages purgeable"),
        "compressor_mb": pages_to_mb("Pages occupied by compressor"),
        "compressed_pages_mb": pages_to_mb("Pages stored in compressor"),
        "counters": {
            "swapins": raw.get("Swapins", 0),
            "swapouts": raw.get("Swapouts", 0),
            "pageins": raw.get("Pageins", 0),
            "pageouts": raw.get("Pageouts", 0),
            "compressions": raw.get("Compressions", 0),
            "decompressions": raw.get("Decompressions", 0),
        },
    }


_SWAP_RE = re.compile(
    r"total\s*=\s*([\d.]+)([KMGTP]?)\s+used\s*=\s*([\d.]+)([KMGTP]?)\s+free\s*=\s*([\d.]+)([KMGTP]?)"
)
_UNIT_TO_MB = {"": 1.0 / (1024 * 1024), "K": 1.0 / 1024, "M": 1.0, "G": 1024.0, "T": 1024.0 * 1024}


def parse_swapusage(text: str) -> dict[str, float | None]:
    """Parse `sysctl -n vm.swapusage`."""
    m = _SWAP_RE.search(text)
    if not m:
        return {"swap_total_mb": None, "swap_used_mb": None, "swap_free_mb": None}
    tot = float(m.group(1)) * _UNIT_TO_MB.get(m.group(2), 1.0)
    used = float(m.group(3)) * _UNIT_TO_MB.get(m.group(4), 1.0)
    free = float(m.group(5)) * _UNIT_TO_MB.get(m.group(6), 1.0)
    return {
        "swap_total_mb": round(tot, 1),
        "swap_used_mb": round(used, 1),
        "swap_free_mb": round(free, 1),
    }


_MEM_PRESSURE_RE = re.compile(r"System-wide memory free percentage:\s*(\d+)%")


def parse_memory_pressure(text: str) -> int | None:
    """Parse `memory_pressure -Q` free percentage."""
    m = _MEM_PRESSURE_RE.search(text)
    return int(m.group(1)) if m else None


_CPU_SPEED_LIMIT_RE = re.compile(r"CPU_Speed_Limit\s*=\s*(\d+)")
_THERMAL_LEVEL_RE = re.compile(r"Thermal_Level\s*=\s*(.+)")


def parse_pmset_therm(text: str) -> dict[str, Any]:
    """Parse `pmset -g therm` for CPU throttling or thermal warnings."""
    speed_m = _CPU_SPEED_LIMIT_RE.search(text)
    therm_m = _THERMAL_LEVEL_RE.search(text)
    speed_limit = int(speed_m.group(1)) if speed_m else None
    thermal_level = therm_m.group(1).strip() if therm_m else None
    return {
        "cpu_speed_limit": speed_limit,
        "thermal_level": thermal_level,
    }


_APP_BUNDLE_RE = re.compile(r"/([^/]+)\.app(?:/|$)")
_PS_LINE_RE = re.compile(
    r"^\s*(\d+)\s+(\d+)\s+([\d.]+)\s+([\d.]+)\s+(\d+)\s+(\S+)\s+(.*)$"
)


def extract_app_and_name(cmd: str) -> tuple[str, str]:
    """Return (app_group, short_proc_name) for a full command line."""
    apps = _APP_BUNDLE_RE.findall(cmd)
    if apps:
        return apps[0], apps[-1]

    stripped = cmd.strip()
    if not stripped:
        return "unknown", "unknown"

    first = stripped.split()[0]
    base = os.path.basename(first.rstrip(":")) or first
    base = base.lstrip("-")
    return base, base


def parse_ps_output(text: str, top_n: int = 8) -> dict[str, Any]:
    """Parse `ps -axo pid=,ppid=,%cpu=,%mem=,rss=,state=,args=` output."""
    procs: list[dict[str, Any]] = []
    app_agg: dict[str, dict[str, Any]] = {}
    running = 0
    stuck = 0
    zombie = 0
    stuck_procs: list[dict[str, Any]] = []

    for line in text.splitlines():
        m = _PS_LINE_RE.match(line)
        if not m:
            continue
        pid = int(m.group(1))
        ppid = int(m.group(2))
        cpu_pct = float(m.group(3))
        mem_pct = float(m.group(4))
        rss_kb = int(m.group(5))
        state = m.group(6)
        args = m.group(7).strip()

        rss_mb = round(rss_kb / 1024.0, 1)
        app_group, name = extract_app_and_name(args)

        primary_state = state[0] if state else ""
        if primary_state == "R":
            running += 1
        elif primary_state == "U":
            stuck += 1
        elif primary_state == "Z":
            zombie += 1

        entry = {
            "pid": pid,
            "ppid": ppid,
            "cpu_pct": round(cpu_pct, 1),
            "mem_pct": round(mem_pct, 1),
            "rss_mb": rss_mb,
            "state": state,
            "name": name,
            "app": app_group,
            "cmd": args[:180],
        }
        procs.append(entry)

        if primary_state == "U" and len(stuck_procs) < 10:
            stuck_procs.append(entry)

        agg = app_agg.get(app_group)
        if agg is None:
            app_agg[app_group] = {
                "app": app_group,
                "procs": 1,
                "cpu_pct": cpu_pct,
                "rss_mb": rss_mb,
            }
        else:
            agg["procs"] += 1
            agg["cpu_pct"] += cpu_pct
            agg["rss_mb"] += rss_mb

    top_cpu = sorted(procs, key=lambda p: (p["cpu_pct"], p["rss_mb"]), reverse=True)[:top_n]
    top_mem = sorted(procs, key=lambda p: (p["rss_mb"], p["cpu_pct"]), reverse=True)[:top_n]

    apps_list = [
        {
            "app": a["app"],
            "procs": a["procs"],
            "cpu_pct": round(a["cpu_pct"], 1),
            "rss_mb": round(a["rss_mb"], 1),
        }
        for a in app_agg.values()
    ]
    top_apps_mem = sorted(apps_list, key=lambda a: (a["rss_mb"], a["cpu_pct"]), reverse=True)[:top_n]
    top_apps_cpu = sorted(apps_list, key=lambda a: (a["cpu_pct"], a["rss_mb"]), reverse=True)[:top_n]

    return {
        "total": len(procs),
        "running": running,
        "stuck": stuck,
        "zombie": zombie,
        "top_cpu": top_cpu,
        "top_mem": top_mem,
        "stuck_procs": stuck_procs,
        "top_apps_mem": top_apps_mem,
        "top_apps_cpu": top_apps_cpu,
    }


def read_disk_root() -> dict[str, float | None]:
    """Read free space on root filesystem (zero subprocesses)."""
    try:
        st = os.statvfs("/")
        total = st.f_blocks * st.f_frsize
        avail = st.f_bavail * st.f_frsize
        used_pct = round(100.0 * (total - avail) / total, 1) if total > 0 else None
        return {
            "root_free_gb": round(avail / (1024**3), 1),
            "root_total_gb": round(total / (1024**3), 1),
            "root_used_pct": used_pct,
        }
    except OSError:
        return {"root_free_gb": None, "root_total_gb": None, "root_used_pct": None}


def compute_vm_rates(
    prev_counters: dict[str, int] | None,
    curr_counters: dict[str, int],
    dt: float,
) -> dict[str, float | None]:
    """Compute per-second VM/swap rates between two `vm_stat` snapshots."""
    keys = ("swapins", "swapouts", "pageins", "pageouts", "compressions", "decompressions")
    if prev_counters is None or dt <= 0:
        return {f"{k}_per_s": None for k in keys}
    rates: dict[str, float | None] = {}
    for k in keys:
        delta = curr_counters.get(k, 0) - prev_counters.get(k, 0)
        rates[f"{k}_per_s"] = round(max(0.0, delta / dt), 1)
    return rates


def evaluate_alerts(sample: dict[str, Any]) -> tuple[str, list[str]]:
    """Classify slowdown alerts and severity ('ok' | 'warn' | 'critical')."""
    alerts: list[str] = []
    level = 0  # 0=ok, 1=warn, 2=critical

    def flag(code: str, sev: int) -> None:
        nonlocal level
        alerts.append(code)
        if sev > level:
            level = sev

    cpu = sample.get("cpu", {})
    total_cpu = cpu.get("total_pct")
    sys_cpu = cpu.get("sys_pct")
    load_1m = cpu.get("load_1m")
    ncpu = cpu.get("ncpu") or 1

    if total_cpu is not None and total_cpu >= 85.0:
        flag("HIGH_CPU", 2 if total_cpu >= 95.0 else 1)
    if sys_cpu is not None and sys_cpu >= 40.0:
        flag("HIGH_SYS_CPU", 2 if sys_cpu >= 55.0 else 1)
    if load_1m is not None and load_1m >= ncpu * 2.0:
        flag("HIGH_LOAD", 2 if load_1m >= ncpu * 3.0 else 1)

    mem = sample.get("memory", {})
    p_free = mem.get("pressure_free_pct")
    if p_free is not None:
        if p_free <= 10:
            flag("CRITICAL_MEM_PRESSURE", 2)
        elif p_free <= 20:
            flag("LOW_MEM_FREE", 1)

    swap_used = mem.get("swap_used_mb")
    if swap_used is not None and swap_used >= 4096.0:
        flag("HIGH_SWAP", 2 if swap_used >= 8192.0 else 1)

    si = mem.get("swapins_per_s")
    so = mem.get("swapouts_per_s")
    if si is not None and so is not None:
        thrash = si + so
        if thrash >= 500.0:
            flag("SWAP_THRASH", 2 if thrash >= 2000.0 else 1)

    procs = sample.get("processes", {})
    stuck = procs.get("stuck", 0)
    if stuck >= 3:
        flag("STUCK_PROCS", 2 if stuck >= 8 else 1)

    therm = sample.get("thermal", {})
    speed_limit = therm.get("cpu_speed_limit")
    if speed_limit is not None and speed_limit < 100:
        flag("THERMAL_THROTTLE", 2 if speed_limit <= 70 else 1)

    disk = sample.get("disk", {})
    free_gb = disk.get("root_free_gb")
    if free_gb is not None and free_gb < 10.0:
        flag("LOW_DISK", 2 if free_gb < 5.0 else 1)

    severity = ("ok", "warn", "critical")[level]
    return severity, alerts


class ActivityCollector:
    """Stateful collector that tracks previous ticks/counters for accurate deltas."""

    def __init__(self, top_n: int = 8, therm_every: int = 6) -> None:
        self.top_n = top_n
        self.therm_every = max(1, therm_every)
        self._ncpu = os.cpu_count() or 1
        self._mem_total_mb = self._read_total_mem_mb()
        self._prev_cpu_ticks: tuple[int, int, int, int] | None = None
        self._prev_vm_counters: dict[str, int] | None = None
        self._prev_mono: float | None = None
        self._last_therm: dict[str, Any] = {"cpu_speed_limit": None, "thermal_level": None}
        self._sample_index = 0

    @staticmethod
    def _read_total_mem_mb() -> float | None:
        out = _run_cmd(["sysctl", "-n", "hw.memsize"]).strip()
        try:
            return round(int(out) / (1024 * 1024), 1)
        except ValueError:
            return None

    def collect(self, one_shot: bool = False) -> dict[str, Any]:
        """Collect one complete diagnostic sample."""
        if one_shot and self._prev_cpu_ticks is None:
            self._prev_cpu_ticks = read_cpu_ticks()
            self._prev_vm_counters = parse_vm_stat(_run_cmd(["vm_stat"]))["counters"]
            self._prev_mono = time.monotonic()
            ps_out = _run_cmd(["ps", "-axo", "pid=,ppid=,%cpu=,%mem=,rss=,state=,args="])
            swap_out = _run_cmd(["sysctl", "-n", "vm.swapusage"])
            mp_out = _run_cmd(["memory_pressure", "-Q"])
            therm_out = _run_cmd(["pmset", "-g", "therm"])
            self._last_therm = parse_pmset_therm(therm_out)
            elapsed = time.monotonic() - self._prev_mono
            if elapsed < 0.5:
                time.sleep(0.5 - elapsed)
            curr_ticks = read_cpu_ticks()
            # macOS on Apple Silicon can batch HOST_CPU_LOAD_INFO updates (~0.5-1s)
            wait_deadline = time.monotonic() + 1.0
            while (
                self._prev_cpu_ticks is not None
                and curr_ticks == self._prev_cpu_ticks
                and time.monotonic() < wait_deadline
            ):
                time.sleep(0.1)
                curr_ticks = read_cpu_ticks()
            vm_out = _run_cmd(["vm_stat"])
            curr_mono = time.monotonic()
        else:
            curr_ticks = read_cpu_ticks()
            curr_mono = time.monotonic()
            vm_out = _run_cmd(["vm_stat"])
            swap_out = _run_cmd(["sysctl", "-n", "vm.swapusage"])
            mp_out = _run_cmd(["memory_pressure", "-Q"])
            ps_out = _run_cmd(["ps", "-axo", "pid=,ppid=,%cpu=,%mem=,rss=,state=,args="])
            if self._sample_index % self.therm_every == 0:
                self._last_therm = parse_pmset_therm(_run_cmd(["pmset", "-g", "therm"]))

        now_dt = datetime.now().astimezone()
        dt = (curr_mono - self._prev_mono) if self._prev_mono is not None else 0.0

        cpu_delta = compute_cpu_delta(self._prev_cpu_ticks, curr_ticks)
        try:
            load_1m, load_5m, load_15m = (round(x, 2) for x in os.getloadavg())
        except OSError:
            load_1m = load_5m = load_15m = None

        cpu_block: dict[str, Any] = {
            "ncpu": self._ncpu,
            "load_1m": load_1m,
            "load_5m": load_5m,
            "load_15m": load_15m,
            "user_pct": cpu_delta["user_pct"] if cpu_delta else None,
            "sys_pct": cpu_delta["sys_pct"] if cpu_delta else None,
            "idle_pct": cpu_delta["idle_pct"] if cpu_delta else None,
            "total_pct": cpu_delta["total_pct"] if cpu_delta else None,
        }

        vm = parse_vm_stat(vm_out)
        vm_rates = compute_vm_rates(self._prev_vm_counters, vm["counters"], dt)
        swap = parse_swapusage(swap_out)
        pressure_free = parse_memory_pressure(mp_out)

        mem_block: dict[str, Any] = {
            "total_mb": self._mem_total_mb,
            "pressure_free_pct": pressure_free,
            "wired_mb": vm["wired_mb"],
            "active_mb": vm["active_mb"],
            "inactive_mb": vm["inactive_mb"],
            "free_mb": vm["free_mb"],
            "compressor_mb": vm["compressor_mb"],
            "compressed_pages_mb": vm["compressed_pages_mb"],
            **swap,
            **vm_rates,
        }

        procs_block = parse_ps_output(ps_out, top_n=self.top_n)
        disk_block = read_disk_root()

        self._prev_cpu_ticks = curr_ticks
        self._prev_vm_counters = vm["counters"]
        self._prev_mono = curr_mono
        self._sample_index += 1

        sample: dict[str, Any] = {
            "type": "sample",
            "ts": now_dt.isoformat(timespec="seconds"),
            "epoch": round(now_dt.timestamp(), 3),
            "cpu": cpu_block,
            "memory": mem_block,
            "disk": disk_block,
            "thermal": dict(self._last_therm),
            "processes": procs_block,
        }
        severity, alerts = evaluate_alerts(sample)
        sample["severity"] = severity
        sample["alerts"] = alerts
        return sample
