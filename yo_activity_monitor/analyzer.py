"""Slowdown analysis, episode detection, culprit ranking, and terminal formatting."""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any


def _fmt_num(val: float | int | None, fmt: str = ".1f", suffix: str = "") -> str:
    if val is None:
        return "-"
    return f"{val:{fmt}}{suffix}"


def _fmt_gb(mb: float | None) -> str:
    if mb is None:
        return "-"
    if mb >= 1024:
        return f"{mb / 1024.0:.1f}G"
    return f"{mb:.0f}M"


def _short_time(ts: str) -> str:
    # "2026-11-19T21:25:00-08:00" -> "21:25:00"
    if "T" in ts:
        t = ts.split("T", 1)[1]
        for sep in ("+", "-", "Z"):
            if sep in t:
                t = t.split(sep, 1)[0]
                break
        return t
    return ts


def _percentile(sorted_vals: list[float], p: float) -> float | None:
    if not sorted_vals:
        return None
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    idx = (len(sorted_vals) - 1) * p
    lo = int(idx)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = idx - lo
    return round(sorted_vals[lo] * (1 - frac) + sorted_vals[hi] * frac, 2)


def _metric_stats(values: list[float]) -> dict[str, float | None]:
    if not values:
        return {"min": None, "avg": None, "p95": None, "max": None}
    sv = sorted(values)
    return {
        "min": round(sv[0], 2),
        "avg": round(sum(sv) / len(sv), 2),
        "p95": _percentile(sv, 0.95),
        "max": round(sv[-1], 2),
    }


def format_sample_line(rec: dict[str, Any]) -> str:
    """Render one record (sample or user mark) as a dense diagnostic line."""
    rec_type = rec.get("type", "sample")
    ts_short = _short_time(str(rec.get("ts", "")))
    if rec_type == "mark":
        note = rec.get("note", "")
        return f"{ts_short} [MARK] >>> {note}"

    sev = str(rec.get("severity", "ok")).upper()
    sev_tag = {"OK": " OK ", "WARN": "WARN", "CRITICAL": "CRIT"}.get(sev, sev[:4])

    cpu = rec.get("cpu", {})
    mem = rec.get("memory", {})
    procs = rec.get("processes", {})
    alerts = rec.get("alerts") or []

    cpu_s = _fmt_num(cpu.get("total_pct"), ".0f", "%")
    sys_s = _fmt_num(cpu.get("sys_pct"), ".0f", "%")
    load_s = _fmt_num(cpu.get("load_1m"), ".1f")
    mfree_s = _fmt_num(mem.get("pressure_free_pct"), ".0f", "%")
    wired_s = _fmt_gb(mem.get("wired_mb"))
    swap_s = _fmt_gb(mem.get("swap_used_mb"))

    si = mem.get("swapins_per_s")
    so = mem.get("swapouts_per_s")
    thrash_s = f" thrash={si + so:.0f}/s" if (si is not None and so is not None and (si + so) >= 10) else ""

    stuck = procs.get("stuck", 0)
    stuck_s = f" stuck={stuck}" if stuck else ""

    top_cpu = procs.get("top_cpu") or []
    top_str = ""
    if top_cpu:
        p = top_cpu[0]
        top_str = f" | top={p['name']}({p['cpu_pct']:.0f}% {_fmt_gb(p['rss_mb'])})"

    alert_str = f" | {','.join(alerts)}" if alerts else ""

    return (
        f"{ts_short} [{sev_tag}] "
        f"CPU {cpu_s}(sys {sys_s}) Load {load_s} | "
        f"MemFree {mfree_s} Wired {wired_s} Swap {swap_s}{thrash_s}{stuck_s}"
        f"{top_str}{alert_str}"
    )


def format_snapshot(rec: dict[str, Any]) -> str:
    """Render a full multi-section diagnostic snapshot."""
    cpu = rec.get("cpu", {})
    mem = rec.get("memory", {})
    disk = rec.get("disk", {})
    therm = rec.get("thermal", {})
    procs = rec.get("processes", {})
    alerts = rec.get("alerts") or []
    sev = str(rec.get("severity", "ok")).upper()

    lines = [
        f"yo-activity-monitor snapshot @ {rec.get('ts', '')}  [{sev}]",
        "=" * 78,
    ]
    if alerts:
        lines.append(f"ALERTS: {', '.join(alerts)}")
        lines.append("-" * 78)

    lines.append(
        f"CPU    : total={_fmt_num(cpu.get('total_pct'), '.1f', '%')} "
        f"(user={_fmt_num(cpu.get('user_pct'), '.1f', '%')} "
        f"sys={_fmt_num(cpu.get('sys_pct'), '.1f', '%')} "
        f"idle={_fmt_num(cpu.get('idle_pct'), '.1f', '%')}) | "
        f"load={_fmt_num(cpu.get('load_1m'), '.2f')} / "
        f"{_fmt_num(cpu.get('load_5m'), '.2f')} / "
        f"{_fmt_num(cpu.get('load_15m'), '.2f')} ({cpu.get('ncpu', '?')} cores)"
    )

    si = mem.get("swapins_per_s")
    so = mem.get("swapouts_per_s")
    thrash_val = (si + so) if (si is not None and so is not None) else None
    lines.append(
        f"MEMORY : pressure_free={_fmt_num(mem.get('pressure_free_pct'), '.0f', '%')} | "
        f"total={_fmt_gb(mem.get('total_mb'))} wired={_fmt_gb(mem.get('wired_mb'))} "
        f"active={_fmt_gb(mem.get('active_mb'))} compressor={_fmt_gb(mem.get('compressor_mb'))} "
        f"free={_fmt_gb(mem.get('free_mb'))}"
    )
    lines.append(
        f"SWAP   : used={_fmt_gb(mem.get('swap_used_mb'))} / {_fmt_gb(mem.get('swap_total_mb'))} | "
        f"thrash={_fmt_num(thrash_val, '.0f', ' pg/s')} "
        f"(in={_fmt_num(si, '.0f')}/s out={_fmt_num(so, '.0f')}/s) | "
        f"pageins={_fmt_num(mem.get('pageins_per_s'), '.0f')}/s"
    )
    lines.append(
        f"SYSTEM : procs={procs.get('total', 0)} (running={procs.get('running', 0)}, "
        f"stuck={procs.get('stuck', 0)}, zombie={procs.get('zombie', 0)}) | "
        f"disk_free={_fmt_num(disk.get('root_free_gb'), '.1f', 'G')} "
        f"({_fmt_num(disk.get('root_used_pct'), '.1f', '% used')}) | "
        f"cpu_speed_limit={therm.get('cpu_speed_limit') or 'normal'}"
    )

    lines.append("")
    lines.append("TOP CPU PROCESSES")
    lines.append(f"  {'PID':>6}  {'%CPU':>6}  {'RSS':>7}  {'ST':<4}  {'NAME':<26}  COMMAND")
    for p in procs.get("top_cpu") or []:
        lines.append(
            f"  {p['pid']:>6}  {p['cpu_pct']:>6.1f}  {_fmt_gb(p['rss_mb']):>7}  "
            f"{p['state']:<4}  {p['name'][:26]:<26}  {p.get('cmd', '')[:60]}"
        )

    lines.append("")
    lines.append("TOP MEMORY PROCESSES")
    lines.append(f"  {'PID':>6}  {'RSS':>7}  {'%CPU':>6}  {'ST':<4}  {'NAME':<26}  COMMAND")
    for p in procs.get("top_mem") or []:
        lines.append(
            f"  {p['pid']:>6}  {_fmt_gb(p['rss_mb']):>7}  {p['cpu_pct']:>6.1f}  "
            f"{p['state']:<4}  {p['name'][:26]:<26}  {p.get('cmd', '')[:60]}"
        )

    top_apps = procs.get("top_apps_mem") or []
    if top_apps:
        lines.append("")
        lines.append("TOP APPS (GROUPED BY BUNDLE/BINARY)")
        lines.append(f"  {'APP':<30}  {'PROCS':>5}  {'TOTAL RSS':>9}  {'TOTAL %CPU':>10}")
        for a in top_apps:
            lines.append(
                f"  {a['app'][:30]:<30}  {a['procs']:>5}  "
                f"{_fmt_gb(a['rss_mb']):>9}  {a['cpu_pct']:>9.1f}%"
            )

    stuck_procs = procs.get("stuck_procs") or []
    if stuck_procs:
        lines.append("")
        lines.append("STUCK PROCESSES (UNINTERRUPTIBLE 'U' STATE)")
        for p in stuck_procs:
            lines.append(
                f"  PID {p['pid']:>6}  {_fmt_gb(p['rss_mb']):>7}  {p['name'][:28]:<28}  {p.get('cmd', '')[:65]}"
            )

    return "\n".join(lines)


def _detect_episodes(samples: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group contiguous warn/critical samples into slowdown episodes."""
    if not samples:
        return []

    # Estimate typical sampling interval to allow bridging tiny 1-sample hiccups
    epochs = [s["epoch"] for s in samples if s.get("epoch") is not None]
    deltas = sorted(
        epochs[i] - epochs[i - 1]
        for i in range(1, len(epochs))
        if 0 < (epochs[i] - epochs[i - 1]) < 300
    )
    median_dt = deltas[len(deltas) // 2] if deltas else 5.0
    max_gap = max(15.0, median_dt * 3.0)

    episodes: list[dict[str, Any]] = []
    cur: list[dict[str, Any]] = []

    def flush() -> None:
        if not cur:
            return
        ep_alerts: Counter[str] = Counter()
        cpu_culprits: Counter[str] = Counter()
        mem_culprits: Counter[str] = Counter()
        app_culprits: Counter[str] = Counter()

        peak_sev = "warn"
        peak_cpu = None
        peak_sys = None
        peak_load = None
        min_mfree = None
        peak_swap_mb = None
        peak_thrash = None

        for s in cur:
            if s.get("severity") == "critical":
                peak_sev = "critical"
            for a in s.get("alerts") or []:
                ep_alerts[a] += 1

            c = s.get("cpu", {})
            m = s.get("memory", {})
            p = s.get("processes", {})

            if c.get("total_pct") is not None:
                peak_cpu = max(peak_cpu, c["total_pct"]) if peak_cpu is not None else c["total_pct"]
            if c.get("sys_pct") is not None:
                peak_sys = max(peak_sys, c["sys_pct"]) if peak_sys is not None else c["sys_pct"]
            if c.get("load_1m") is not None:
                peak_load = max(peak_load, c["load_1m"]) if peak_load is not None else c["load_1m"]
            if m.get("pressure_free_pct") is not None:
                min_mfree = (
                    min(min_mfree, m["pressure_free_pct"])
                    if min_mfree is not None
                    else m["pressure_free_pct"]
                )
            if m.get("swap_used_mb") is not None:
                peak_swap_mb = (
                    max(peak_swap_mb, m["swap_used_mb"])
                    if peak_swap_mb is not None
                    else m["swap_used_mb"]
                )
            if m.get("swapins_per_s") is not None and m.get("swapouts_per_s") is not None:
                th = m["swapins_per_s"] + m["swapouts_per_s"]
                peak_thrash = max(peak_thrash, th) if peak_thrash is not None else th

            top_cpu = p.get("top_cpu") or []
            if top_cpu:
                cpu_culprits[top_cpu[0]["name"]] += top_cpu[0]["cpu_pct"]
            top_mem = p.get("top_mem") or []
            if top_mem:
                mem_culprits[top_mem[0]["name"]] += top_mem[0]["rss_mb"]
            top_apps = p.get("top_apps_mem") or []
            if top_apps:
                app_culprits[top_apps[0]["app"]] += top_apps[0]["rss_mb"]

        start_ep = cur[0].get("epoch")
        end_ep = cur[-1].get("epoch")
        duration_s = round(max(0.0, (end_ep - start_ep) if (start_ep and end_ep) else 0.0), 1)

        episodes.append(
            {
                "start_ts": cur[0].get("ts"),
                "end_ts": cur[-1].get("ts"),
                "duration_s": duration_s,
                "samples": len(cur),
                "peak_severity": peak_sev,
                "peak_cpu_pct": peak_cpu,
                "peak_sys_pct": peak_sys,
                "peak_load_1m": peak_load,
                "min_mem_free_pct": min_mfree,
                "peak_swap_mb": peak_swap_mb,
                "peak_thrash_per_s": round(peak_thrash, 1) if peak_thrash is not None else None,
                "alerts": [k for k, _ in ep_alerts.most_common(5)],
                "top_cpu_culprit": cpu_culprits.most_common(1)[0][0] if cpu_culprits else None,
                "top_mem_culprit": mem_culprits.most_common(1)[0][0] if mem_culprits else None,
                "top_app_culprit": app_culprits.most_common(1)[0][0] if app_culprits else None,
            }
        )
        cur.clear()

    for s in samples:
        is_bad = s.get("severity") in ("warn", "critical")
        if is_bad:
            if cur:
                prev_ep = cur[-1].get("epoch")
                curr_ep = s.get("epoch")
                if prev_ep is not None and curr_ep is not None and (curr_ep - prev_ep) > max_gap:
                    flush()
            cur.append(s)
        else:
            flush()
    flush()
    return episodes


def analyze_records(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute summary stats, slowdown episodes, and culprit rankings."""
    samples = [r for r in records if r.get("type", "sample") == "sample"]
    marks = [r for r in records if r.get("type") == "mark"]

    sev_counts: Counter[str] = Counter()
    alert_counts: Counter[str] = Counter()

    cpu_totals: list[float] = []
    cpu_sys: list[float] = []
    loads: list[float] = []
    mfree: list[float] = []
    wired_mb: list[float] = []
    swap_mb: list[float] = []
    thrash: list[float] = []
    stuck_list: list[float] = []

    for s in samples:
        sev_counts[s.get("severity", "ok")] += 1
        for a in s.get("alerts") or []:
            alert_counts[a] += 1

        c = s.get("cpu", {})
        m = s.get("memory", {})
        p = s.get("processes", {})

        if c.get("total_pct") is not None:
            cpu_totals.append(float(c["total_pct"]))
        if c.get("sys_pct") is not None:
            cpu_sys.append(float(c["sys_pct"]))
        if c.get("load_1m") is not None:
            loads.append(float(c["load_1m"]))
        if m.get("pressure_free_pct") is not None:
            mfree.append(float(m["pressure_free_pct"]))
        if m.get("wired_mb") is not None:
            wired_mb.append(float(m["wired_mb"]))
        if m.get("swap_used_mb") is not None:
            swap_mb.append(float(m["swap_used_mb"]))
        if m.get("swapins_per_s") is not None and m.get("swapouts_per_s") is not None:
            thrash.append(float(m["swapins_per_s"]) + float(m["swapouts_per_s"]))
        if p.get("stuck") is not None:
            stuck_list.append(float(p["stuck"]))

    slow_samples = [s for s in samples if s.get("severity") in ("warn", "critical")]
    culprit_pool = slow_samples if slow_samples else samples
    culprit_scope = "slowdown_samples" if slow_samples else "all_samples"

    proc_cpu_acc: dict[str, list[float]] = defaultdict(list)
    proc_mem_acc: dict[str, list[float]] = defaultdict(list)
    app_mem_acc: dict[str, list[float]] = defaultdict(list)
    app_cpu_acc: dict[str, list[float]] = defaultdict(list)

    for s in culprit_pool:
        p = s.get("processes", {})
        # Deduplicate per sample by name taking max or sum across top entries
        seen_cpu: dict[str, float] = {}
        for item in p.get("top_cpu") or []:
            nm = item["name"]
            seen_cpu[nm] = seen_cpu.get(nm, 0.0) + float(item["cpu_pct"])
        for nm, val in seen_cpu.items():
            proc_cpu_acc[nm].append(val)

        seen_mem: dict[str, float] = {}
        for item in p.get("top_mem") or []:
            nm = item["name"]
            seen_mem[nm] = seen_mem.get(nm, 0.0) + float(item["rss_mb"])
        for nm, val in seen_mem.items():
            proc_mem_acc[nm].append(val)

        for a in p.get("top_apps_mem") or []:
            app_mem_acc[a["app"]].append(float(a["rss_mb"]))
            app_cpu_acc[a["app"]].append(float(a["cpu_pct"]))
        for a in p.get("top_apps_cpu") or []:
            if a["app"] not in {x["app"] for x in (p.get("top_apps_mem") or [])}:
                app_cpu_acc[a["app"]].append(float(a["cpu_pct"]))
                app_mem_acc[a["app"]].append(float(a["rss_mb"]))

    pool_n = max(1, len(culprit_pool))

    def rank(acc: dict[str, list[float]], top_k: int = 8) -> list[dict[str, Any]]:
        rows = []
        for name, vals in acc.items():
            rows.append(
                {
                    "name": name,
                    "appearances": len(vals),
                    "presence_pct": round(100.0 * len(vals) / pool_n, 1),
                    "avg": round(sum(vals) / len(vals), 1),
                    "max": round(max(vals), 1),
                    "score": sum(vals),
                }
            )
        rows.sort(key=lambda r: (r["score"], r["max"]), reverse=True)
        return [{k: v for k, v in r.items() if k != "score"} for r in rows[:top_k]]

    episodes = _detect_episodes(samples)

    return {
        "sample_count": len(samples),
        "mark_count": len(marks),
        "start_ts": samples[0].get("ts") if samples else None,
        "end_ts": samples[-1].get("ts") if samples else None,
        "severity_counts": {
            "ok": sev_counts.get("ok", 0),
            "warn": sev_counts.get("warn", 0),
            "critical": sev_counts.get("critical", 0),
        },
        "stats": {
            "cpu_total_pct": _metric_stats(cpu_totals),
            "cpu_sys_pct": _metric_stats(cpu_sys),
            "load_1m": _metric_stats(loads),
            "pressure_free_pct": _metric_stats(mfree),
            "wired_mb": _metric_stats(wired_mb),
            "swap_used_mb": _metric_stats(swap_mb),
            "swap_thrash_per_s": _metric_stats(thrash),
            "stuck_procs": _metric_stats(stuck_list),
        },
        "alert_counts": dict(alert_counts.most_common()),
        "culprit_scope": culprit_scope,
        "culprits": {
            "top_cpu_procs": rank(proc_cpu_acc),
            "top_mem_procs": rank(proc_mem_acc),
            "top_apps_mem": rank(app_mem_acc),
            "top_apps_cpu": rank(app_cpu_acc),
        },
        "episodes": episodes,
        "marks": [{"ts": m.get("ts"), "note": m.get("note", "")} for m in marks],
    }


def format_report(analysis: dict[str, Any]) -> str:
    """Format analysis dict into an actionable slowdown diagnosis report."""
    n = analysis["sample_count"]
    if n == 0:
        return "No samples found for the selected time range."

    sc = analysis["severity_counts"]
    st = analysis["stats"]
    lines = [
        "yo-activity-monitor slowdown report",
        "=" * 78,
        f"Window   : {analysis['start_ts']}  ->  {analysis['end_ts']}",
        f"Samples  : {n} total  (ok={sc['ok']}, warn={sc['warn']}, critical={sc['critical']})  |  Marks: {analysis['mark_count']}",
        "",
        "METRIC SUMMARY",
        f"  {'METRIC':<24}  {'MIN':>9}  {'AVG':>9}  {'P95':>9}  {'MAX':>9}",
    ]

    def row(label: str, key: str, fmt: str = ".1f", suffix: str = "", gb: bool = False) -> str:
        d = st[key]
        if gb:
            return (
                f"  {label:<24}  {_fmt_gb(d['min']):>9}  {_fmt_gb(d['avg']):>9}  "
                f"{_fmt_gb(d['p95']):>9}  {_fmt_gb(d['max']):>9}"
            )
        return (
            f"  {label:<24}  {_fmt_num(d['min'], fmt, suffix):>9}  "
            f"{_fmt_num(d['avg'], fmt, suffix):>9}  "
            f"{_fmt_num(d['p95'], fmt, suffix):>9}  "
            f"{_fmt_num(d['max'], fmt, suffix):>9}"
        )

    lines.append(row("CPU Total", "cpu_total_pct", ".1f", "%"))
    lines.append(row("CPU System (kernel)", "cpu_sys_pct", ".1f", "%"))
    lines.append(row("Load Avg (1m)", "load_1m", ".2f"))
    lines.append(row("Mem Pressure Free", "pressure_free_pct", ".0f", "%"))
    lines.append(row("Wired Memory", "wired_mb", gb=True))
    lines.append(row("Swap Used", "swap_used_mb", gb=True))
    lines.append(row("Swap Thrash (pg/s)", "swap_thrash_per_s", ".0f"))
    lines.append(row("Stuck Procs (U)", "stuck_procs", ".0f"))

    if analysis["alert_counts"]:
        lines.append("")
        lines.append("ALERT FREQUENCY")
        for code, cnt in analysis["alert_counts"].items():
            pct = 100.0 * cnt / n
            lines.append(f"  {code:<24}  {cnt:>5} samples ({pct:5.1f}%)")

    scope_label = (
        "DURING SLOWDOWN SAMPLES"
        if analysis["culprit_scope"] == "slowdown_samples"
        else "ACROSS ALL SAMPLES (no slowdown alerts triggered)"
    )

    culprits = analysis["culprits"]
    if culprits["top_apps_mem"]:
        lines.append("")
        lines.append(f"TOP APPS BY MEMORY ({scope_label})")
        lines.append(f"  {'APP':<30}  {'SEEN':>7}  {'AVG RSS':>9}  {'MAX RSS':>9}")
        for r in culprits["top_apps_mem"]:
            lines.append(
                f"  {r['name'][:30]:<30}  {r['presence_pct']:>6.0f}%  "
                f"{_fmt_gb(r['avg']):>9}  {_fmt_gb(r['max']):>9}"
            )

    if culprits["top_cpu_procs"]:
        lines.append("")
        lines.append(f"TOP PROCESSES BY CPU ({scope_label})")
        lines.append(f"  {'PROCESS':<30}  {'SEEN':>7}  {'AVG %CPU':>9}  {'MAX %CPU':>9}")
        for r in culprits["top_cpu_procs"]:
            lines.append(
                f"  {r['name'][:30]:<30}  {r['presence_pct']:>6.0f}%  "
                f"{r['avg']:>8.1f}%  {r['max']:>8.1f}%"
            )

    episodes = analysis["episodes"]
    if episodes:
        lines.append("")
        lines.append(f"SLOWDOWN EPISODES ({len(episodes)} detected)")
        for idx, ep in enumerate(episodes[-12:], start=max(1, len(episodes) - 11)):
            sev = ep["peak_severity"].upper()
            lines.append(
                f"  #{idx} [{sev}] {_short_time(ep['start_ts'])} -> {_short_time(ep['end_ts'])} "
                f"({ep['duration_s']:.0f}s, {ep['samples']} samples)"
            )
            lines.append(
                f"      peak CPU={_fmt_num(ep['peak_cpu_pct'], '.0f', '%')}(sys {_fmt_num(ep['peak_sys_pct'], '.0f', '%')}) "
                f"load={_fmt_num(ep['peak_load_1m'], '.1f')} "
                f"minMemFree={_fmt_num(ep['min_mem_free_pct'], '.0f', '%')} "
                f"peakSwap={_fmt_gb(ep['peak_swap_mb'])} "
                f"thrash={_fmt_num(ep['peak_thrash_per_s'], '.0f', '/s')}"
            )
            lines.append(
                f"      alerts={','.join(ep['alerts'])} | "
                f"topCPU={ep['top_cpu_culprit'] or '-'}  topAppMem={ep['top_app_culprit'] or '-'}"
            )

    if analysis["marks"]:
        lines.append("")
        lines.append("USER MARKS")
        for m in analysis["marks"]:
            lines.append(f"  {m['ts']}  {m['note']}")

    return "\n".join(lines)
