"""Unit and smoke tests for yo-activity-monitor."""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from yo_activity_monitor.analyzer import analyze_records, format_report, format_sample_line, format_snapshot
from yo_activity_monitor.collector import (
    ActivityCollector,
    compute_cpu_delta,
    compute_vm_rates,
    evaluate_alerts,
    extract_app_and_name,
    parse_memory_pressure,
    parse_pmset_therm,
    parse_ps_output,
    parse_swapusage,
    parse_vm_stat,
)
from yo_activity_monitor.storage import (
    append_record,
    load_records,
    parse_since,
    prune_old_logs,
)


SAMPLE_VM_STAT = """Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                                3720.
Pages active:                             44751.
Pages inactive:                           39398.
Pages speculative:                         3756.
Pages wired down:                        769929.
Pages purgeable:                             26.
Pages stored in compressor:             1527071.
Pages occupied by compressor:            134654.
Decompressions:                       278218872.
Compressions:                         302644875.
Pageins:                               56596492.
Pageouts:                               1397053.
Swapins:                               44472180.
Swapouts:                              46336459.
"""

SAMPLE_PS = """    1     0   0.0  0.0   3520 Ss   /sbin/launchd
  199  1268  45.2  2.1 409600 R    /Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper (Renderer).app/Contents/MacOS/Google Chrome Helper (Renderer) --type=renderer
  205  1268  10.0  3.0 614400 S    /Applications/Google Chrome.app/Contents/MacOS/Google Chrome
  501     1 120.5 15.0 2097152 U   /opt/homebrew/bin/ollama serve
  999     1   0.0  0.0   1024 U    /usr/libexec/mds_stores
"""


class CollectorParserTests(unittest.TestCase):
    def test_cpu_delta_and_wrap(self) -> None:
        res = compute_cpu_delta((100, 50, 850, 0), (130, 110, 860, 0))
        self.assertIsNotNone(res)
        assert res is not None
        self.assertEqual(res["user_pct"], 30.0)
        self.assertEqual(res["sys_pct"], 60.0)
        self.assertEqual(res["idle_pct"], 10.0)
        self.assertEqual(res["total_pct"], 90.0)

        # uint32 wrap-around
        wrapped = compute_cpu_delta((2**32 - 10, 0, 0, 0), (10, 20, 60, 0))
        assert wrapped is not None
        self.assertEqual(wrapped["user_pct"], 20.0)
        self.assertEqual(wrapped["sys_pct"], 20.0)
        self.assertEqual(wrapped["idle_pct"], 60.0)

    def test_parse_vm_stat_and_rates(self) -> None:
        vm = parse_vm_stat(SAMPLE_VM_STAT)
        self.assertEqual(vm["page_size"], 16384)
        self.assertAlmostEqual(vm["wired_mb"], 769929 * 16384 / (1024 * 1024), places=1)
        self.assertEqual(vm["counters"]["swapins"], 44472180)
        rates = compute_vm_rates(
            {"swapins": 1000, "swapouts": 2000, "pageins": 0, "pageouts": 0, "compressions": 0, "decompressions": 0},
            {"swapins": 3500, "swapouts": 4500, "pageins": 500, "pageouts": 0, "compressions": 0, "decompressions": 0},
            5.0,
        )
        self.assertEqual(rates["swapins_per_s"], 500.0)
        self.assertEqual(rates["swapouts_per_s"], 500.0)
        self.assertEqual(rates["pageins_per_s"], 100.0)

    def test_parse_swap_pressure_therm(self) -> None:
        sw = parse_swapusage("total = 13312.00M  used = 12473.06M  free = 838.94M  (encrypted)")
        self.assertEqual(sw["swap_total_mb"], 13312.0)
        self.assertEqual(sw["swap_used_mb"], 12473.1)

        mp = parse_memory_pressure("The system has 17179869184.\nSystem-wide memory free percentage: 9%\n")
        self.assertEqual(mp, 9)

        th_normal = parse_pmset_therm("Note: No thermal warning level has been recorded")
        self.assertIsNone(th_normal["cpu_speed_limit"])

        th_hot = parse_pmset_therm("CPU_Scheduler_Limit = 100\nCPU_Speed_Limit = 65\n")
        self.assertEqual(th_hot["cpu_speed_limit"], 65)

    def test_extract_app_and_parse_ps(self) -> None:
        app, name = extract_app_and_name(
            "/Applications/Google Chrome.app/Contents/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper"
        )
        self.assertEqual(app, "Google Chrome")
        self.assertEqual(name, "Google Chrome Helper")

        ps = parse_ps_output(SAMPLE_PS, top_n=5)
        self.assertEqual(ps["total"], 5)
        self.assertEqual(ps["running"], 1)
        self.assertEqual(ps["stuck"], 2)
        self.assertEqual(ps["top_cpu"][0]["name"], "ollama")
        self.assertEqual(ps["top_mem"][0]["name"], "ollama")
        # Both Chrome processes rolled into Google Chrome
        chrome_app = next(a for a in ps["top_apps_mem"] if a["app"] == "Google Chrome")
        self.assertEqual(chrome_app["procs"], 2)
        self.assertAlmostEqual(chrome_app["rss_mb"], 1000.0, places=0)

    def test_evaluate_alerts(self) -> None:
        sample = {
            "cpu": {"total_pct": 98.0, "sys_pct": 60.0, "load_1m": 35.0, "ncpu": 10},
            "memory": {"pressure_free_pct": 8, "swap_used_mb": 12000.0, "swapins_per_s": 1200.0, "swapouts_per_s": 1100.0},
            "processes": {"stuck": 9},
            "thermal": {"cpu_speed_limit": 70},
            "disk": {"root_free_gb": 4.0},
        }
        sev, alerts = evaluate_alerts(sample)
        self.assertEqual(sev, "critical")
        for expected in (
            "HIGH_CPU",
            "HIGH_SYS_CPU",
            "HIGH_LOAD",
            "CRITICAL_MEM_PRESSURE",
            "HIGH_SWAP",
            "SWAP_THRASH",
            "STUCK_PROCS",
            "THERMAL_THROTTLE",
            "LOW_DISK",
        ):
            self.assertIn(expected, alerts)


class StorageAndAnalysisTests(unittest.TestCase):
    def test_storage_prune_and_since(self) -> None:
        now = 1_700_000_000.0
        self.assertAlmostEqual(parse_since("30m", now=now), now - 1800.0)
        self.assertAlmostEqual(parse_since("2h", now=now), now - 7200.0)
        self.assertIsNone(parse_since("all", now=now))

        with tempfile.TemporaryDirectory() as tmp:
            log_dir = Path(tmp)
            old_date = (datetime.now().astimezone() - timedelta(days=20)).strftime("%Y-%m-%d")
            recent_date = datetime.now().astimezone().strftime("%Y-%m-%d")
            old_file = log_dir / f"activity-{old_date}.jsonl"
            recent_file = log_dir / f"activity-{recent_date}.jsonl"
            old_file.write_text("{}\n", encoding="utf-8")
            recent_file.write_text("{}\n", encoding="utf-8")

            removed = prune_old_logs(log_dir, retention_days=14)
            self.assertEqual(removed, [old_file])
            self.assertFalse(old_file.exists())
            self.assertTrue(recent_file.exists())

    def test_episodes_and_report(self) -> None:
        base_ep = 1_700_000_000.0
        records = [
            {
                "type": "sample",
                "ts": "2026-11-19T21:00:00-08:00",
                "epoch": base_ep,
                "severity": "ok",
                "alerts": [],
                "cpu": {"total_pct": 15.0, "sys_pct": 5.0, "load_1m": 2.0, "ncpu": 10},
                "memory": {"pressure_free_pct": 55, "wired_mb": 3000.0, "swap_used_mb": 500.0, "swapins_per_s": 0.0, "swapouts_per_s": 0.0},
                "processes": {"stuck": 0, "top_cpu": [{"name": "WindowServer", "cpu_pct": 10.0, "rss_mb": 200.0}], "top_mem": [], "top_apps_mem": [{"app": "Chrome", "rss_mb": 1000.0, "cpu_pct": 5.0}], "top_apps_cpu": []},
            },
            {
                "type": "sample",
                "ts": "2026-11-19T21:00:05-08:00",
                "epoch": base_ep + 5,
                "severity": "critical",
                "alerts": ["CRITICAL_MEM_PRESSURE", "HIGH_CPU"],
                "cpu": {"total_pct": 99.0, "sys_pct": 62.0, "load_1m": 32.0, "ncpu": 10},
                "memory": {"pressure_free_pct": 8, "wired_mb": 12000.0, "swap_used_mb": 12500.0, "swapins_per_s": 900.0, "swapouts_per_s": 800.0},
                "processes": {"stuck": 6, "top_cpu": [{"name": "ollama", "cpu_pct": 210.0, "rss_mb": 4500.0}], "top_mem": [{"name": "ollama", "cpu_pct": 210.0, "rss_mb": 4500.0}], "top_apps_mem": [{"app": "ollama", "rss_mb": 4500.0, "cpu_pct": 210.0}], "top_apps_cpu": []},
            },
            {
                "type": "mark",
                "ts": "2026-11-19T21:00:07-08:00",
                "epoch": base_ep + 7,
                "note": "UI froze completely",
            },
            {
                "type": "sample",
                "ts": "2026-11-19T21:00:10-08:00",
                "epoch": base_ep + 10,
                "severity": "warn",
                "alerts": ["LOW_MEM_FREE"],
                "cpu": {"total_pct": 70.0, "sys_pct": 30.0, "load_1m": 18.0, "ncpu": 10},
                "memory": {"pressure_free_pct": 16, "wired_mb": 10000.0, "swap_used_mb": 11000.0, "swapins_per_s": 200.0, "swapouts_per_s": 100.0},
                "processes": {"stuck": 2, "top_cpu": [{"name": "ollama", "cpu_pct": 110.0, "rss_mb": 4000.0}], "top_mem": [{"name": "ollama", "cpu_pct": 110.0, "rss_mb": 4000.0}], "top_apps_mem": [{"app": "ollama", "rss_mb": 4000.0, "cpu_pct": 110.0}], "top_apps_cpu": []},
            },
        ]

        with tempfile.TemporaryDirectory() as tmp:
            log_dir = Path(tmp)
            for rec in records:
                append_record(log_dir, rec)
            loaded = load_records(log_dir)
            self.assertEqual(len(loaded), 4)

        analysis = analyze_records(records)
        self.assertEqual(analysis["sample_count"], 3)
        self.assertEqual(analysis["mark_count"], 1)
        self.assertEqual(len(analysis["episodes"]), 1)
        ep = analysis["episodes"][0]
        self.assertEqual(ep["peak_severity"], "critical")
        self.assertEqual(ep["duration_s"], 5.0)
        self.assertEqual(ep["top_cpu_culprit"], "ollama")

        report = format_report(analysis)
        self.assertIn("SLOWDOWN EPISODES (1 detected)", report)
        self.assertIn("UI froze completely", report)
        self.assertIn("ollama", report)

    def test_live_smoke_collect(self) -> None:
        collector = ActivityCollector(top_n=5)
        sample = collector.collect(one_shot=True)
        self.assertEqual(sample["type"], "sample")
        self.assertIsNotNone(sample["cpu"]["total_pct"])
        self.assertIsNotNone(sample["memory"]["wired_mb"])
        self.assertGreater(sample["processes"]["total"], 10)
        # Ensure JSON serializable and formatters run cleanly
        json.dumps(sample)
        self.assertIn("CPU", format_sample_line(sample))
        self.assertIn("TOP CPU PROCESSES", format_snapshot(sample))


if __name__ == "__main__":
    unittest.main()
