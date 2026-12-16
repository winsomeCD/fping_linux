"""
Comprehensive Unit Tests for fping_linux & fping_linux_probes
"""

import asyncio
import os
import sys
from pathlib import Path
from unittest.mock import AsyncMock, patch
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication
from fping_linux_probes import (
    DNSResolver,
    NameLookupError,
    ProbeResult,
    build_fping_command,
    calculate_fping_timing,
    calculate_rfc3550_jitter,
    calculate_percentile,
    normalize_targets,
    parse_fping_event,
    parse_fping_text_line,
)
from fping_linux import (
    DNSIssuesDialog,
    PingMonitorApp,
    SortableTableWidgetItem,
    _sanitize_csv_cell,
)


class TestNormalizeTargets(unittest.TestCase):
    def test_normalize_valid_comma_and_spaces(self):
        raw = " 8.8.8.8, 1.1.1.1, google.com  "
        targets, dupes = normalize_targets(raw)
        self.assertEqual(targets, ["8.8.8.8", "1.1.1.1", "google.com"])
        self.assertEqual(dupes, 0)

    def test_normalize_duplicates(self):
        raw = "8.8.8.8, 1.1.1.1, 8.8.8.8, 1.1.1.1"
        targets, dupes = normalize_targets(raw)
        self.assertEqual(targets, ["8.8.8.8", "1.1.1.1"])
        self.assertEqual(dupes, 2)

    def test_normalize_newlines_and_tabs(self):
        raw = "8.8.8.8\n1.1.1.1\t9.9.9.9"
        targets, dupes = normalize_targets(raw)
        self.assertEqual(targets, ["8.8.8.8", "1.1.1.1", "9.9.9.9"])
        self.assertEqual(dupes, 0)

    def test_normalize_empty(self):
        targets, dupes = normalize_targets("")
        self.assertEqual(targets, [])
        self.assertEqual(dupes, 0)

    def test_normalize_invalid_characters(self):
        with self.assertRaises(ValueError):
            normalize_targets("8.8.8.8; rm -rf /")

    def test_cidr_expansion_24(self):
        targets, dupes = normalize_targets("10.128.7.0/24")
        self.assertEqual(len(targets), 254)
        self.assertEqual(targets[0], "10.128.7.1")
        self.assertEqual(targets[-1], "10.128.7.254")
        self.assertNotIn("10.128.7.0", targets)
        self.assertNotIn("10.128.7.255", targets)
        self.assertEqual(dupes, 0)

    def test_cidr_expansion_with_host_bits(self):
        targets, dupes = normalize_targets("10.128.7.50/24")
        self.assertEqual(len(targets), 254)
        self.assertEqual(targets[0], "10.128.7.1")
        self.assertEqual(targets[-1], "10.128.7.254")

    def test_cidr_safety_threshold_22_allowed(self):
        # /22 generates 1022 usable hosts
        targets, dupes = normalize_targets("10.0.0.0/22")
        self.assertEqual(len(targets), 1022)
        self.assertEqual(dupes, 0)

    def test_cidr_safety_threshold_22_exceeded(self):
        # Prefixes broader than /22 (e.g. /21, /16, /8, /0) must be rejected
        for prefix in (21, 16, 15, 8):
            with self.assertRaises(ValueError) as ctx:
                normalize_targets(f"10.0.0.0/{prefix}")
            self.assertIn("/22", str(ctx.exception))

    def test_cidr_boundary_31_and_32(self):
        targets_31, _ = normalize_targets("192.168.1.0/31")
        self.assertEqual(targets_31, ["192.168.1.0", "192.168.1.1"])

        targets_32, _ = normalize_targets("192.168.1.5/32")
        self.assertEqual(targets_32, ["192.168.1.5"])

    def test_cidr_mixed_with_domains_and_ips_deduplication(self):
        raw = "10.128.7.1, 10.128.7.0/24, 8.8.8.8, google.com"
        targets, dupes = normalize_targets(raw)
        # 10.128.7.1 is duplicate because /24 also produces 10.128.7.1
        self.assertEqual(dupes, 1)
        self.assertEqual(len(targets), 256)  # 254 hosts + 8.8.8.8 + google.com
        self.assertIn("10.128.7.1", targets)
        self.assertIn("8.8.8.8", targets)
        self.assertIn("google.com", targets)

    def test_cidr_ipv6_expansion_and_limit(self):
        targets, dupes = normalize_targets("2001:db8::/126")
        self.assertEqual(len(targets), 4)
        self.assertEqual(dupes, 0)

        with self.assertRaises(ValueError) as ctx:
            normalize_targets("2001:db8::/64")
        self.assertIn("IPv6", str(ctx.exception))


class TestNetworkMetrics(unittest.TestCase):
    def test_rfc3550_jitter_calculation(self):
        # Empty or single sample has 0 jitter
        self.assertEqual(calculate_rfc3550_jitter([]), 0.0)
        self.assertEqual(calculate_rfc3550_jitter([10.0]), 0.0)
        # Constant latency has 0 jitter
        self.assertEqual(calculate_rfc3550_jitter([15.0, 15.0, 15.0]), 0.0)
        # Fluctuating samples: difference of 16 ms in first step adds 1.0 ms jitter
        samples = [10.0, 26.0]
        # J_1 = 0 + (16 - 0) / 16 = 1.0
        self.assertAlmostEqual(calculate_rfc3550_jitter(samples), 1.0, places=2)

    def test_percentile_calculation(self):
        self.assertEqual(calculate_percentile([], 95), 0.0)
        samples = list(range(1, 101))  # 1 to 100
        # 95th percentile of 1..100 should be approx 95.05
        p95 = calculate_percentile(samples, 95)
        self.assertTrue(94.0 <= p95 <= 96.0)
        self.assertEqual(calculate_percentile([10.0], 95), 10.0)


class TestCalculateFpingTiming(unittest.TestCase):
    def test_timing_calculation_normal(self):
        period, timeout, gap = calculate_fping_timing(
            target_count=10,
            interval_seconds=1.0,
            timeout_seconds=0.5,
            requested_send_gap_ms=10,
        )
        self.assertEqual(timeout, 500)
        self.assertGreaterEqual(period, 1000)
        self.assertLessEqual(gap, 100)

    def test_timing_zero_targets_raises(self):
        with self.assertRaises(ValueError):
            calculate_fping_timing(0, 1.0, 0.5, 10)


class TestBuildFpingCommand(unittest.TestCase):
    def test_command_json(self):
        cmd = build_fping_command("fping", use_json=True, payload_size=56, send_gap_ms=10, period_ms=1000, timeout_ms=500)
        self.assertIn("-J", cmd)
        self.assertIn("-l", cmd)
        self.assertIn("-e", cmd)
        self.assertIn("-r", cmd)
        self.assertEqual(cmd[0], "fping")

    def test_command_text(self):
        cmd = build_fping_command("fping", use_json=False, payload_size=64, send_gap_ms=5, period_ms=500, timeout_ms=250)
        self.assertNotIn("-J", cmd)
        self.assertIn("-b", cmd)
        self.assertIn("64", cmd)


class TestParseFpingEvent(unittest.TestCase):
    def test_parse_json_reply(self):
        payload = '{"resp": {"host": "8.8.8.8", "seq": 0, "rtt": 12.34}}'
        host, res = parse_fping_event(payload)
        self.assertEqual(host, "8.8.8.8")
        self.assertEqual(res.status, "Connected")
        self.assertAlmostEqual(res.latency_ms, 12.34)

    def test_parse_json_timeout(self):
        payload = '{"timeout": {"host": "192.0.2.1", "seq": 0}}'
        host, res = parse_fping_event(payload)
        self.assertEqual(host, "192.0.2.1")
        self.assertEqual(res.status, "No ICMP Reply")
        self.assertIsNone(res.latency_ms)


class TestParseFpingTextLine(unittest.TestCase):
    def test_parse_text_reply(self):
        line = "8.8.8.8 : [0], 84 bytes, 14.2 ms (14.2 avg, 0% loss)"
        host, res = parse_fping_text_line(line)
        self.assertEqual(host, "8.8.8.8")
        self.assertEqual(res.status, "Connected")
        self.assertAlmostEqual(res.latency_ms, 14.2)

    def test_parse_text_timed_out(self):
        line = "192.0.2.1 : [0], timed out"
        host, res = parse_fping_text_line(line)
        self.assertEqual(host, "192.0.2.1")
        self.assertEqual(res.status, "No ICMP Reply")
        self.assertIsNone(res.latency_ms)

    def test_parse_text_unreachable(self):
        line = "192.0.2.1 : [0], unreachable"
        host, res = parse_fping_text_line(line)
        self.assertEqual(host, "192.0.2.1")
        self.assertEqual(res.status, "Unreachable")


class TestDNSResolver(unittest.TestCase):
    def test_resolver_ip_literal(self):
        resolver = DNSResolver()
        resolved = asyncio.run(resolver.resolve("8.8.8.8"))
        self.assertEqual(resolved, "8.8.8.8")

    def test_resolver_caching(self):
        resolver = DNSResolver(ttl_seconds=60)
        res1 = asyncio.run(resolver.resolve("1.1.1.1"))
        res2 = asyncio.run(resolver.resolve("1.1.1.1"))
        self.assertEqual(res1, res2)

    def test_multi_check_dns_failure(self):
        """Verify that DNSResolver performs more than 1 DNS check on invalid targets before raising."""
        resolver = DNSResolver(retries=3, retry_delay=0.05)
        call_count = 0

        async def _test():
            nonlocal call_count
            loop = asyncio.get_running_loop()
            orig_getaddrinfo = loop.getaddrinfo

            async def mock_getaddrinfo(*args, **kwargs):
                nonlocal call_count
                call_count += 1
                raise OSError("Name or service not known")

            loop.getaddrinfo = mock_getaddrinfo
            try:
                with self.assertRaises(NameLookupError) as ctx:
                    await resolver.resolve("definitely-unresolved-host.invalid")
                self.assertGreaterEqual(ctx.exception.attempts, 2)
                self.assertGreaterEqual(call_count, 2)
            finally:
                loop.getaddrinfo = orig_getaddrinfo

        asyncio.run(_test())

    def test_multi_check_success_after_initial_glitch(self):
        """Verify that a transient glitch on check 1 recovers on check 2."""
        resolver = DNSResolver(retries=3, retry_delay=0.05)
        call_count = 0

        async def _test():
            nonlocal call_count
            loop = asyncio.get_running_loop()
            orig_getaddrinfo = loop.getaddrinfo

            async def mock_getaddrinfo(host, port, *args, **kwargs):
                nonlocal call_count
                call_count += 1
                if call_count <= 2:  # fail both IPv4 and IPv6 on attempt 1
                    raise OSError("Temporary name server failure")
                # succeed on attempt 2
                return [(None, None, None, None, ("93.184.216.34", 0))]

            loop.getaddrinfo = mock_getaddrinfo
            try:
                ip = await resolver.resolve("recovered.example.com")
                self.assertEqual(ip, "93.184.216.34")
                self.assertGreater(call_count, 2)
            finally:
                loop.getaddrinfo = orig_getaddrinfo

        asyncio.run(_test())

    def test_pre_resolve_large_fleet_does_not_timeout_in_queue(self):
        """Verify that a fleet with many domains waiting in the semaphore queue does not prematurely time out."""
        resolver = DNSResolver(max_concurrent=5, retries=2, retry_delay=0.01)

        async def _test():
            loop = asyncio.get_running_loop()
            orig_getaddrinfo = loop.getaddrinfo

            async def mock_getaddrinfo(host, port, *args, **kwargs):
                await asyncio.sleep(0.01)
                return [(None, None, None, None, ("192.0.2.1", 0))]

            loop.getaddrinfo = mock_getaddrinfo
            try:
                targets = [f"queued_host_{i}.lan" for i in range(40)]
                resolved = await resolver.pre_resolve_all(targets)
                self.assertEqual(len(resolved), 40)
                for target in targets:
                    self.assertEqual(resolved[target], "192.0.2.1")
            finally:
                loop.getaddrinfo = orig_getaddrinfo

        asyncio.run(_test())


class TestSortableTableWidgetItem(unittest.TestCase):
    def test_numeric_sorting(self):
        item1 = SortableTableWidgetItem("12.5 ms", numeric=True)
        item2 = SortableTableWidgetItem("5.1 ms", numeric=True)
        item3 = SortableTableWidgetItem("100.0 ms", numeric=True)

        self.assertTrue(item2 < item1)
        self.assertTrue(item1 < item3)
        self.assertTrue(item2 < item3)

    def test_text_sorting(self):
        item_a = SortableTableWidgetItem("alpha", numeric=False)
        item_b = SortableTableWidgetItem("beta", numeric=False)
        self.assertTrue(item_a < item_b)


class TestDNSIssuesIsolationAndUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        cls.app = QApplication.instance()
        if cls.app is None:
            cls.app = QApplication(sys.argv)

    def test_dns_issues_dialog_and_export(self):
        issues = [
            ("bad1.invalid", {"last_error": "DNS resolution failed after 3 checks: lookup timed out", "last_down_time": "2026-10-18 12:00:00"}),
            ("bad2.invalid", {"last_error": "DNS resolution failed after 3 checks: no address found", "last_down_time": "2026-10-18 12:01:00"}),
        ]
        dialog = DNSIssuesDialog(issues, dark=True)
        dialog.show()
        self.app.processEvents()

        self.assertEqual(dialog.table.rowCount(), 2)
        self.assertEqual(dialog.table.item(0, 0).text(), "bad1.invalid")
        self.assertEqual(dialog.table.item(0, 1).text(), "DNS Error")
        self.assertIn("3 checks", dialog.table.item(0, 2).text())

        # Test filtering
        dialog._filter_table("bad2")
        self.assertTrue(dialog.table.isRowHidden(0))
        self.assertFalse(dialog.table.isRowHidden(1))
        self.assertIn("1 of 2", dialog.counter_label.text())

        dialog._filter_table("")
        self.assertFalse(dialog.table.isRowHidden(0))
        self.assertFalse(dialog.table.isRowHidden(1))
        dialog.close()

    def test_dns_error_host_excluded_from_table_and_chart(self):
        win = PingMonitorApp()
        win.show()
        self.app.processEvents()

        # Set up 3 hosts directly
        hosts = ["valid1.test", "valid2.test", "bad-dns.invalid"]
        win.hosts = hosts
        win.host_entry.setText(", ".join(hosts))
        win.is_monitoring = True
        win._run_id = 42

        for host in hosts:
            win.host_data[host] = {
                "sent": 0, "received": 0, "checks": 0,
                "latencies": [], "latency_count": 0, "latency_sum": 0.0,
                "min_latency": None, "max_latency": None,
                "consecutive_fails": 0, "last_status": "Queued",
                "last_error": None, "last_down_time": "-",
                "timeline_stats": [], "log_rows": [],
            }
            row = win.table.rowCount()
            win.table.insertRow(row)
            item = SortableTableWidgetItem(host)
            win.table.setItem(row, 0, item)
            win._host_items[host] = item

        self.assertEqual(win.table.rowCount(), 3)

        # Emit results
        win._handle_probe_result(42, "valid1.test", ProbeResult("Connected", 12.4))
        win._handle_probe_result(42, "valid2.test", ProbeResult("No ICMP Reply", None))
        win._handle_probe_result(
            42, "bad-dns.invalid",
            ProbeResult("DNS Error", error="DNS lookup failed after 3 checks", packet_sent=False)
        )
        self.app.processEvents()
        win.refresh_dashboard()

        # 1. DNS error host MUST be removed from Live Telemetry table!
        table_hosts = [win.table.item(r, 0).text() for r in range(win.table.rowCount())]
        self.assertIn("valid1.test", table_hosts)
        self.assertIn("valid2.test", table_hosts)
        self.assertNotIn("bad-dns.invalid", table_hosts)
        self.assertEqual(win.table.rowCount(), 2)

        # 2. DNS Pill button must show count
        self.assertEqual(win.dns_issues_btn.text(), "⚠ 1 DNS Issue")

        # 3. Chart data MUST exclude the DNS Error host
        chart_data = win.chart.history
        self.assertIn("valid1.test", chart_data)
        self.assertIn("valid2.test", chart_data)
        self.assertNotIn("bad-dns.invalid", chart_data)

        # 4. Header label must show monitored count
        self.assertIn("2 monitored", win.host_count_label.text())

        # 5. Down summary label must mention DNS issue
        self.assertIn("1 DNS issue", win.down_summary_label.text())

        win.is_monitoring = False
        win.close()

    def test_chart_caps_at_top_20_hosts_for_legibility(self):
        win = PingMonitorApp()
        win.show()
        self.app.processEvents()

        # Generate 120 resolvable hosts + 2 DNS failed hosts (122 total)
        hosts = [f"host_{i}.lan" for i in range(1, 121)] + ["dns_bad_1.corp", "dns_bad_2.corp"]
        win.hosts = hosts
        win.host_entry.setText(", ".join(hosts))
        win.is_monitoring = True
        win._run_id = 99

        for i, host in enumerate(hosts):
            if "dns_bad" in host:
                win.host_data[host] = {
                    "sent": 0, "received": 0, "checks": 0,
                    "latencies": [], "latency_count": 0, "latency_sum": 0.0,
                    "min_latency": None, "max_latency": None,
                    "consecutive_fails": 3, "last_status": "DNS Error",
                    "last_error": "Lookup failed after 3 checks", "last_down_time": "-",
                    "timeline_stats": [], "log_rows": [],
                }
            else:
                win.host_data[host] = {
                    "sent": 5, "received": 5, "checks": 5,
                    "latencies": [10.0 + (i % 20), 12.0 + (i % 20)], "latency_count": 2, "latency_sum": 22.0,
                    "min_latency": 10.0, "max_latency": 12.0,
                    "consecutive_fails": 0, "last_status": "Connected",
                    "last_error": None, "last_down_time": "-",
                    "timeline_stats": [], "log_rows": [],
                }
            row = win.table.rowCount()
            win.table.insertRow(row)
            item = SortableTableWidgetItem(host)
            win.table.setItem(row, 0, item)
            win._host_items[host] = item

        self.app.processEvents()
        win.refresh_dashboard()
        self.app.processEvents()

        # Latency chart must strictly contain top 20 hosts for legibility
        self.assertEqual(len(win.chart.history), 20)
        self.assertEqual(win.chart.total_candidates, 120)

        # Must contain first 20 hosts (host_1..host_20)
        for i in range(1, 21):
            self.assertIn(f"host_{i}.lan", win.chart.history)

        # Must NOT contain host 21 or beyond in the chart
        self.assertNotIn("host_21.lan", win.chart.history)
        self.assertNotIn("host_50.lan", win.chart.history)
        self.assertNotIn("host_120.lan", win.chart.history)
        self.assertNotIn("dns_bad_1.corp", win.chart.history)

        # Repaint must execute without exception
        win.chart.repaint()
        self.app.processEvents()

        win.is_monitoring = False
        win.close()

    def test_packet_loss_sorting_and_row_integrity(self):
        win = PingMonitorApp()
        win.show()
        self.app.processEvents()

        hosts = [f"host_{i}.net" for i in range(1, 21)]
        win.hosts = hosts
        win.host_entry.setText(", ".join(hosts))
        win.is_monitoring = True
        win._run_id = 10

        for i, host in enumerate(hosts):
            win.host_data[host] = {
                "sent": 10, "received": 10 - (i % 5) * 2, "checks": 10,
                "latencies": [15.0 + i], "latency_count": 1, "latency_sum": 15.0 + i,
                "min_latency": 15.0 + i, "max_latency": 15.0 + i,
                "consecutive_fails": (i % 5), "last_status": "Connected",
                "last_error": None, "last_down_time": "-",
                "timeline_stats": [], "log_rows": [],
            }
            row = win.table.rowCount()
            win.table.insertRow(row)
            loss_pct = ((10 - win.host_data[host]["received"]) / 10) * 100
            vals = [host, "Connected", "10", f"{15.0+i:.1f} ms", f"{loss_pct:.1f}%", str(i % 5)]
            sort_vals = {2: 10, 3: 15.0 + i, 4: loss_pct, 5: i % 5}
            for col, val in enumerate(vals):
                it = SortableTableWidgetItem(val, numeric=col in (2, 3, 4, 5), sort_value=sort_vals.get(col))
                win.table.setItem(row, col, it)
                if col == 0:
                    win._host_items[host] = it

        # Click Packet Loss header (col 4) - should default to Descending (highest loss first)
        win.on_table_header_clicked(4)
        self.app.processEvents()

        # Check top row has highest loss
        top_loss_item = win.table.item(0, 4)
        top_loss_val = top_loss_item.data(Qt.UserRole)
        self.assertEqual(top_loss_val, 80.0)

        # Send an update for host_1.net while sort is active
        # host_1 currently has loss 0%. Update it to 100% loss
        win._handle_probe_result(10, "host_1.net", ProbeResult("No ICMP Reply", None))
        self.app.processEvents()

        # Row integrity: col 0 must match host_items lookup
        for host in hosts:
            it = win._host_items[host]
            row_idx = it.row()
            cell_host = win.table.item(row_idx, 0).text()
            self.assertEqual(cell_host, host)

        # Trigger dashboard refresh (which does periodic sort)
        win.refresh_dashboard()
        self.app.processEvents()

        # host_1.net now has loss, ensure it remains matched with its row
        it_1 = win._host_items["host_1.net"]
        row_1 = it_1.row()
        self.assertEqual(win.table.item(row_1, 0).text(), "host_1.net")

        win.is_monitoring = False
        win.close()

    def test_export_default_filenames_include_timestamp(self):
        import re
        win = PingMonitorApp()
        win.show()
        self.app.processEvents()

        target = "router.example"
        win.host_data[target] = {
            "sent": 1, "received": 1, "checks": 1,
            "latencies": [5.0], "latency_count": 1,
            "latency_sum": 5.0, "min_latency": 5.0, "max_latency": 5.0,
            "last_status": "Connected", "last_error": None,
            "consecutive_fails": 0, "last_down_time": "-",
            "timeline_stats": ["Seq 1: Connected"], "log_rows": [(1, "12:00:00", "Connected", "5.0 ms")],
        }
        captured_defaults = {}

        def fake_dialog(title, name_filter, save=False, default_name="", default_suffix=""):
            captured_defaults[default_suffix] = default_name
            return None

        win._open_file_dialog = fake_dialog

        win.export_report_summary()
        win.export_report_xlsx()
        win.export_report_csv()

        self.assertTrue(re.match(r"^network_report_\d{8}_\d{6}\.txt$", captured_defaults.get("txt", "")))
        self.assertTrue(re.match(r"^network_report_\d{8}_\d{6}\.xlsx$", captured_defaults.get("xlsx", "")))
        self.assertTrue(re.match(r"^network_report_\d{8}_\d{6}\.csv$", captured_defaults.get("csv", "")))

        win.close()

    def test_csv_sanitization_dde_attacks(self):
        # Formula injection strings must be prefixed with single quote
        self.assertEqual(_sanitize_csv_cell("=cmd|'/C calc'!A0"), "'=cmd|'/C calc'!A0")
        self.assertEqual(_sanitize_csv_cell("+cmd|'/C calc'!A0"), "'+cmd|'/C calc'!A0")
        self.assertEqual(_sanitize_csv_cell("-cmd|'/C calc'!A0"), "'-cmd|'/C calc'!A0")
        self.assertEqual(_sanitize_csv_cell("@SUM(A1:A10)"), "'@SUM(A1:A10)")
        self.assertEqual(_sanitize_csv_cell("\tmalicious"), "'\tmalicious")
        # Regular numeric values must remain unchanged
        self.assertEqual(_sanitize_csv_cell(12.5), 12.5)
        self.assertEqual(_sanitize_csv_cell("-5.2"), "-5.2")
        self.assertEqual(_sanitize_csv_cell("+10"), "+10")
        self.assertEqual(_sanitize_csv_cell("8.8.8.8"), "8.8.8.8")

    def test_csv_export_includes_recovered_hosts_with_lost_pings(self):
        import csv
        import tempfile
        win = PingMonitorApp()
        win._msg = lambda *args, **kwargs: None
        win._confirm = lambda *args: False
        win.show()
        self.app.processEvents()

        target = "recovered.example"
        win.host_data[target] = {
            "sent": 3, "received": 2, "checks": 3,
            "latencies": [10.0, None, 12.0], "latency_count": 2,
            "latency_sum": 22.0, "min_latency": 10.0, "max_latency": 12.0,
            "last_status": "Connected", "last_error": None,
            "consecutive_fails": 0, "last_down_time": "2026-10-03 12:00:01",
            "timeline_stats": [
                "[2026-10-03 12:00:00] Seq 1: Success — Latency 10.00 ms",
                "[2026-10-03 12:00:01] Seq 2: FAILED — No ICMP Reply",
                "[2026-10-03 12:00:02] Seq 3: Success — Latency 12.00 ms",
            ],
            "log_rows": [
                (1, "2026-10-03 12:00:00", "Success", 10.0),
                (2, "2026-10-03 12:00:01", "No ICMP Reply", ""),
                (3, "2026-10-03 12:00:02", "Success", 12.0),
            ],
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            report_path = Path(tmpdir) / "report_recovered.csv"
            win._open_file_dialog = lambda *args, **kwargs: str(report_path)

            win.export_report_csv()

            with report_path.open(encoding="utf-8-sig", newline="") as report_file:
                rows = list(csv.DictReader(report_file))

            # 1. Recovered host with lost pings must appear in No ICMP Reply section
            no_reply_rows = [r for r in rows if r["Section"] == "No ICMP Reply"]
            self.assertEqual(len(no_reply_rows), 1)
            self.assertEqual(no_reply_rows[0]["Host"], target)
            self.assertIn("Recovered", no_reply_rows[0]["Status"])
            self.assertEqual(no_reply_rows[0]["Last_Down_At"], "2026-10-03 12:00:01")

            # 2. Probe section must contain the No ICMP Reply row with diagnostic details
            probe_rows = [r for r in rows if r["Section"] == "Probe"]
            self.assertEqual(len(probe_rows), 3)
            lost_ping_probe = next(r for r in probe_rows if r["Status"] == "No ICMP Reply")
            self.assertEqual(lost_ping_probe["Sequence"], "2")
            self.assertEqual(lost_ping_probe["Details"], "No ICMP reply before timeout")

        win.close()

    def test_txt_export_includes_recovered_hosts_with_lost_pings(self):
        import tempfile
        win = PingMonitorApp()
        win._msg = lambda *args, **kwargs: None
        win._confirm = lambda *args: False
        win.show()
        self.app.processEvents()

        target = "recovered.example"
        win.host_data[target] = {
            "sent": 3, "received": 2, "checks": 3,
            "latencies": [10.0, None, 12.0], "latency_count": 2,
            "latency_sum": 22.0, "min_latency": 10.0, "max_latency": 12.0,
            "last_status": "Connected", "last_error": None,
            "consecutive_fails": 0, "last_down_time": "2026-10-03 12:00:01",
            "timeline_stats": [
                "[2026-10-03 12:00:00] Seq 1: Success — Latency 10.00 ms",
                "[2026-10-03 12:00:01] Seq 2: FAILED — No ICMP Reply",
                "[2026-10-03 12:00:02] Seq 3: Success — Latency 12.00 ms",
            ],
            "log_rows": [
                (1, "2026-10-03 12:00:00", "Success", 10.0),
                (2, "2026-10-03 12:00:01", "No ICMP Reply", ""),
                (3, "2026-10-03 12:00:02", "Success", 12.0),
            ],
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            report_path = Path(tmpdir) / "report_recovered.txt"
            win._open_file_dialog = lambda *args, **kwargs: str(report_path)

            win.export_report_summary()

            report = report_path.read_text(encoding="utf-8")
            self.assertNotIn("No target recorded an ICMP timeout", report)
            self.assertIn("recovered.example", report)
            self.assertIn("Recovered", report)
            self.assertIn("2026-10-03 12:00:01", report)

        win.close()

    def test_xlsx_export_probe_details_includes_no_icmp_reply_description(self):
        import tempfile
        from openpyxl import load_workbook
        win = PingMonitorApp()
        win._msg = lambda *args, **kwargs: None
        win._confirm = lambda *args: False
        win.show()
        self.app.processEvents()

        target = "recovered.example"
        win.host_data[target] = {
            "sent": 2, "received": 1, "checks": 2,
            "latencies": [10.0, None], "latency_count": 1,
            "latency_sum": 10.0, "min_latency": 10.0, "max_latency": 10.0,
            "last_status": "Connected", "last_error": None,
            "consecutive_fails": 0, "last_down_time": "2026-10-03 12:00:01",
            "timeline_stats": [],
            "log_rows": [
                (1, "2026-10-03 12:00:00", "Success", 10.0),
                (2, "2026-10-03 12:00:01", "No ICMP Reply", ""),
            ],
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            report_path = Path(tmpdir) / "report_recovered.xlsx"
            win._open_file_dialog = lambda *args, **kwargs: str(report_path)

            win.export_report_xlsx()

            workbook = load_workbook(report_path, data_only=True)
            probe_sheet = workbook["Probe Details"]
            rows = list(probe_sheet.iter_rows(values_only=True))
            self.assertEqual(rows[0], ("Host", "Sequence", "Timestamp", "Status", "Latency ms", "Details"))
            lost_ping_row = next(r for r in rows[1:] if r[3] == "No ICMP Reply")
            self.assertEqual(lost_ping_row[0], target)
            self.assertEqual(lost_ping_row[1], 2)
            self.assertEqual(lost_ping_row[5], "No ICMP reply before timeout")

        win.close()

    def test_in_flight_probes_processed_during_stop_pending(self):
        win = PingMonitorApp()
        win._msg = lambda *args, **kwargs: None
        win._confirm = lambda *args: False
        win.show()
        self.app.processEvents()

        target = "pending.example"
        win._run_id = 77
        win.is_monitoring = False
        win._stop_pending = True
        win.host_data[target] = {
            "sent": 0, "received": 0, "checks": 0,
            "latencies": [], "latency_count": 0,
            "latency_sum": 0.0, "min_latency": None, "max_latency": None,
            "timeline_stats": [], "log_rows": [], "last_status": None,
            "last_error": None, "consecutive_fails": 0, "last_down_time": "-",
        }
        win.table.setRowCount(1)
        item = SortableTableWidgetItem(target)
        win.table.setItem(0, 0, item)
        win._host_items[target] = item

        win._handle_probe_result(77, target, ProbeResult("No ICMP Reply"))

        self.assertEqual(len(win.host_data[target]["log_rows"]), 1)
        self.assertEqual(win.host_data[target]["log_rows"][0][2], "No ICMP Reply")
        self.assertEqual(win.host_data[target]["last_status"], "No ICMP Reply")
        self.assertNotEqual(win.host_data[target]["last_down_time"], "-")

        win.close()

    def test_dns_error_host_recovery_reinserts_into_table(self):
        win = PingMonitorApp()
        win._msg = lambda *args, **kwargs: None
        win._confirm = lambda *args: False
        win.show()
        self.app.processEvents()

        target = "flaky.domain"
        win._run_id = 88
        win.is_monitoring = True
        win.host_data[target] = {
            "sent": 0, "received": 0, "checks": 0,
            "latencies": [], "latency_count": 0,
            "latency_sum": 0.0, "min_latency": None, "max_latency": None,
            "timeline_stats": [], "log_rows": [], "last_status": None,
            "last_error": None, "consecutive_fails": 0, "last_down_time": "-",
        }
        win.table.setRowCount(1)
        item = SortableTableWidgetItem(target)
        win.table.setItem(0, 0, item)
        win._host_items[target] = item

        # 1. DNS fails: removed from table
        win._handle_probe_result(88, target, ProbeResult("DNS Error", error="Timeout", packet_sent=False))
        self.assertEqual(win.table.rowCount(), 0)
        self.assertNotIn(target, win._host_items)
        self.assertEqual(win.dns_issues_btn.text(), "⚠ 1 DNS Issue")

        # 2. DNS recovers: re-inserted into table
        win._handle_probe_result(88, target, ProbeResult("Connected", 14.5, packet_sent=True))
        self.assertEqual(win.table.rowCount(), 1)
        self.assertIn(target, win._host_items)
        self.assertEqual(win.table.item(0, 0).text(), target)
        self.assertIn("Connected", win.table.item(0, 1).text())

        # 3. Dashboard refresh updates DNS pill
        win.refresh_dashboard()
        self.assertEqual(win.dns_issues_btn.text(), "0 DNS Issues")

        win.is_monitoring = False
        win.close()

    def test_footer_stats_throttled_to_dashboard_refresh(self):
        win = PingMonitorApp()
        win._msg = lambda *args, **kwargs: None
        win._confirm = lambda *args: False
        win.show()
        self.app.processEvents()

        target = "srv1.local"
        win._run_id = 99
        win.is_monitoring = True
        win.host_data[target] = {
            "sent": 0, "received": 0, "checks": 0,
            "latencies": [], "latency_count": 0,
            "latency_sum": 0.0, "min_latency": None, "max_latency": None,
            "timeline_stats": [], "log_rows": [], "last_status": None,
            "last_error": None, "consecutive_fails": 0, "last_down_time": "-",
        }
        win.table.setRowCount(1)
        item = SortableTableWidgetItem(target)
        win.table.setItem(0, 0, item)
        win._host_items[target] = item

        called_count = 0
        original_update_footer = win.update_footer_stats
        def mock_footer():
            nonlocal called_count
            called_count += 1
            original_update_footer()
        win.update_footer_stats = mock_footer

        # Sending packet result should NOT trigger update_footer_stats directly
        win._handle_probe_result(99, target, ProbeResult("Connected", 11.2, packet_sent=True))
        self.assertEqual(called_count, 0)

        # refresh_dashboard should trigger update_footer_stats
        win.refresh_dashboard()
        self.assertEqual(called_count, 1)

        win.is_monitoring = False
        win.close()

    def test_zero_ms_localhost_vs_none_packet_loss_sentinel(self):
        from fping_linux import HostDetailDialog
        from fping_linux_core import create_host_record, record_probe_result

        rec = create_host_record("127.0.0.1")
        record_probe_result(rec, ProbeResult("Connected", 0.0))
        record_probe_result(rec, ProbeResult("No ICMP Reply", None))
        record_probe_result(rec, ProbeResult("Connected", 0.0))
        self.assertEqual(list(rec["latencies"]), [0.0, None, 0.0])
        # Dropped packet (None) must NOT inject artificial jitter between two 0.0ms replies!
        self.assertEqual(calculate_rfc3550_jitter(list(rec["latencies"])), 0.0)

        dlg = HostDetailDialog("127.0.0.1", rec, dark=True)
        dlg.show()
        self.app.processEvents()
        self.assertEqual(dlg._stat_val_labels["Min Latency"].text(), "0.00 ms")
        self.assertEqual(dlg._stat_val_labels["Recent Samples"].text(), "2")
        self.assertTrue(dlg.down_banner.isVisible())
        dlg.close()

    def test_down_table_live_sort_does_not_overwrite_neighbor_host_cells(self):
        from fping_linux_core import create_host_record, record_probe_result

        win = PingMonitorApp()
        win._msg = lambda *args, **kwargs: None
        win._confirm = lambda *args: False
        win.hosts = ["z-router.corp", "a-router.corp"]
        for h in win.hosts:
            win.host_data[h] = create_host_record(h)

        record_probe_result(win.host_data["z-router.corp"], ProbeResult("No ICMP Reply"), timestamp="2026-12-05 10:00:01")
        record_probe_result(win.host_data["a-router.corp"], ProbeResult("Unreachable"), timestamp="2026-12-05 10:00:02")
        win.refresh_dashboard()

        rows_by_host = {
            win.down_table.item(r, 0).text(): [win.down_table.item(r, c).text() for c in range(5)]
            for r in range(win.down_table.rowCount())
        }
        self.assertEqual(rows_by_host["a-router.corp"][1], "Unreachable")
        self.assertEqual(rows_by_host["a-router.corp"][4], "2026-12-05 10:00:02")
        self.assertEqual(rows_by_host["z-router.corp"][1], "No ICMP Reply")
        self.assertEqual(rows_by_host["z-router.corp"][4], "2026-12-05 10:00:01")
        win.close()

    def test_csv_import_preserves_ip_substrings_and_parenthetical_labels(self):
        import tempfile

        win = PingMonitorApp()
        win._msg = lambda *args, **kwargs: None
        win.host_entry.clear()
        with tempfile.TemporaryDirectory() as tmpdir:
            # 1. Headerless CSV where first host contains "ip" ("wikipedia.org")
            csv1 = Path(tmpdir) / "headerless.csv"
            csv1.write_text("wikipedia.org,1.1.1.1\nsip.example.net,8.8.8.8\n", encoding="utf-8")
            win._open_file_dialog = lambda *a, **kw: str(csv1)
            win.import_hosts_from_file()
            imported = [h.strip() for h in win.host_entry.text().split(",")]
            self.assertEqual(imported, ["wikipedia.org", "1.1.1.1", "sip.example.net", "8.8.8.8"])

            # 2. Headed CSV with "Description, Hostname" + parenthetical label in TXT
            win.host_entry.clear()
            csv2 = Path(tmpdir) / "headed.csv"
            csv2.write_text("Description,Hostname\nPrimary VIP,core-gw.corp\n", encoding="utf-8")
            win._open_file_dialog = lambda *a, **kw: str(csv2)
            win.import_hosts_from_file()
            self.assertEqual(win.host_entry.text(), "core-gw.corp")

            txt1 = Path(tmpdir) / "labeled.txt"
            txt1.write_text("# Core routers\n192.0.2.10 (Core Router)\n", encoding="utf-8")
            win._open_file_dialog = lambda *a, **kw: str(txt1)
            win.import_hosts_from_file()
            self.assertEqual(win.host_entry.text(), "core-gw.corp, 192.0.2.10")
        win.close()

    def test_xlsx_formula_sanitization_and_dns_timestamp(self):
        import tempfile
        from openpyxl import load_workbook
        from fping_linux_core import create_host_record, export_report_xlsx, record_probe_result

        rec_ok = create_host_record("8.8.8.8")
        record_probe_result(rec_ok, ProbeResult("Connected", 14.25), timestamp="2026-12-05 11:00:00")
        rec_dns = create_host_record("bad.invalid")
        record_probe_result(
            rec_dns,
            ProbeResult("DNS Error", error="=cmd|'/C calc'!A0", packet_sent=False),
            timestamp="2026-12-05 11:00:05",
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            xlsx_path = Path(tmpdir) / "safe.xlsx"
            export_report_xlsx({"8.8.8.8": rec_ok, "bad.invalid": rec_dns}, xlsx_path)
            wb = load_workbook(xlsx_path, data_only=False)
            probe_rows = list(wb["Probe Details"].iter_rows(values_only=True))
            # Numeric latency stays float, while formula-like error string is neutralized
            ok_row = next(r for r in probe_rows[1:] if r[0] == "8.8.8.8")
            self.assertEqual(ok_row[4], 14.25)
            dns_sheet_rows = list(wb["DNS Failures"].iter_rows(values_only=True))
            self.assertEqual(dns_sheet_rows[1][2], "2026-12-05 11:00:05")
            self.assertTrue(str(dns_sheet_rows[1][3]).startswith("'="))

    def test_async_icmp_session_ipv6_sockaddr_uses_port_zero(self):
        from fping_linux_probes import AsyncICMPSession

        sess = AsyncICMPSession(payload_size=2400)
        self.assertGreaterEqual(sess._recv_buf_size(), 2656)
        sockaddr_v4 = sess._build_sockaddr("127.0.0.1", is_v6=False)
        self.assertEqual(sockaddr_v4, ("127.0.0.1", 0))
        sockaddr_v6 = sess._build_sockaddr("::1", is_v6=True)
        self.assertEqual(sockaddr_v6[1], 0)


class TestCoreDecoupling(unittest.TestCase):
    def test_core_and_probes_work_without_qt(self):
        import subprocess
        import tempfile

        pkg_dir = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as tmpdir:
            script = (
                "import sys; "
                "sys.modules['PySide6'] = None; "
                "sys.modules['PySide6.QtCore'] = None; "
                f"sys.path.insert(0, {str(pkg_dir)!r}); "
                "from fping_linux_probes import ProbeEngine, ProbeResult, _HAS_QT; "
                "import fping_linux_core as core; "
                "assert _HAS_QT is False; "
                "rec = core.create_host_record('8.8.8.8'); "
                "res, seq, lat, ltxt = core.record_probe_result(rec, ProbeResult('Connected', 12.5)); "
                "assert (seq, lat, ltxt) == (1, 12.5, '12.50 ms'); "
                "snap = {'8.8.8.8': rec}; "
                "summary = core.build_summary_info(snap); "
                "assert summary['Targets responding to ICMP'] == 1; "
                f"core.export_summary_txt(snap, {str(Path(tmpdir) / 'r.txt')!r}); "
                f"core.export_report_csv(snap, {str(Path(tmpdir) / 'r.csv')!r}); "
                f"core.export_report_xlsx(snap, {str(Path(tmpdir) / 'r.xlsx')!r}); "
                "eng = ProbeEngine(['127.0.0.1']); "
                "assert eng.targets == ['127.0.0.1']; "
            )
            proc = subprocess.run(
                [sys.executable, "-c", script],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)

    def test_normalize_targets_canonicalizes_ipv6_literals(self):
        from fping_linux_probes import normalize_targets

        targets, dupes = normalize_targets("2001:0db8::1, 2001:db8::1")
        self.assertEqual(targets, ["2001:db8::1"])
        self.assertEqual(dupes, 1)

    def test_async_icmp_session_processes_v4_and_v6_packets(self):
        import asyncio
        import struct
        from fping_linux_probes import AsyncICMPSession

        async def _run():
            loop = asyncio.get_running_loop()
            sess = AsyncICMPSession(payload_size=16)
            sess._v4_is_dgram = False
            sess._v6_is_dgram = False
            sess._id = 0x1234

            fut4 = loop.create_future()
            sess._pending_v4[("192.0.2.10", 7)] = (fut4, 1.0, 0xCAFEBABE)
            icmp4 = struct.pack("!BBHHHII", 0, 0, 0, 0x1234, 7, 0x46504E47, 0xCAFEBABE)
            ip4 = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp4), 0, 0, 64, 1, 0, b"\xc0\x00\x02\x0a", b"\x7f\x00\x00\x01")
            sess._process_v4_packet(ip4 + icmp4, 1.012, "192.0.2.10")
            self.assertTrue(fut4.done())
            self.assertAlmostEqual(fut4.result(), 12.0, places=1)

            fut6 = loop.create_future()
            sess._pending_v6[("2001:db8::1", 9)] = (fut6, 2.0, 0xDEADBEEF)
            icmp6 = struct.pack("!BBHHHII", 129, 0, 0, 0x1234, 9, 0x46504E47, 0xDEADBEEF)
            sess._process_v6_packet(icmp6, 2.008, "2001:0db8::1")
            self.assertTrue(fut6.done())
            self.assertAlmostEqual(fut6.result(), 8.0, places=1)

        asyncio.run(_run())

    def test_host_detail_dialog_done_stops_refresh_timer(self):
        from fping_linux import HostDetailDialog
        from fping_linux_core import create_host_record

        app = QApplication.instance() or QApplication([])
        dlg = HostDetailDialog("8.8.8.8", create_host_record("8.8.8.8"), dark=True)
        self.assertTrue(dlg._refresh_timer.isActive())
        dlg.accept()
        self.assertFalse(dlg._refresh_timer.isActive())


class TestNocConsoleUpgrades(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def _make_win(self):
        from fping_linux import PingMonitorApp

        win = PingMonitorApp()
        win._msg = lambda *args, **kwargs: None
        win._confirm = lambda *args: True
        win.show()
        self.app.processEvents()
        return win

    def test_extended_table_columns_sparkline_and_six_cards(self):
        from PySide6.QtCore import Qt
        from fping_linux_core import create_host_record

        win = self._make_win()
        try:
            self.assertEqual(win.table.columnCount(), 13)
            self.assertEqual(win.down_table.columnCount(), 6)

            win._run_id = 501
            win.is_monitoring = True
            win.hosts = ["1.1.1.1", "8.8.8.8"]
            for h in win.hosts:
                win.host_data[h] = create_host_record(h)

            win._handle_probe_batch(
                501,
                [
                    ("1.1.1.1", ProbeResult("Connected", 12.0, packet_sent=True)),
                    ("1.1.1.1", ProbeResult("Connected", 18.0, packet_sent=True)),
                    ("8.8.8.8", ProbeResult("Connected", 160.0, packet_sent=True)),
                    ("8.8.8.8", ProbeResult("No ICMP Reply", packet_sent=True)),
                ],
            )
            win.refresh_dashboard()

            self.assertEqual(win.table.rowCount(), 2)
            row_by_host = {win.table.item(r, 0).text(): r for r in range(win.table.rowCount())}
            r1 = row_by_host["1.1.1.1"]
            for col in (6, 7, 8, 9, 10, 11, 12):
                self.assertIsNotNone(win.table.item(r1, col), f"Column {col} missing item")
            self.assertEqual(win.table.item(r1, 6).text(), "12.0 ms")
            self.assertEqual(win.table.item(r1, 8).text(), "18.0 ms")
            trend_item = win.table.item(r1, 11)
            self.assertEqual(trend_item.data(Qt.UserRole + 1), [12.0, 18.0])
            self.assertEqual(trend_item.data(Qt.UserRole + 2), "Connected")

            # Six KPI ribbon cards populated cleanly
            self.assertEqual(win.card_fleet.lbl_val.text(), "2 Targets")
            self.assertNotEqual(win.card_p95_jitter.lbl_val.text(), "—")
            self.assertIn("probes/s", win.card_session.lbl_sub.text())
        finally:
            win.is_monitoring = False
            win.close()

    def test_status_filter_chips_inspector_and_rising_edge_events(self):
        from fping_linux_core import create_host_record

        win = self._make_win()
        try:
            win._run_id = 502
            win.is_monitoring = True
            win.hosts = ["ok.local", "slow.local", "down.local"]
            for h in win.hosts:
                win.host_data[h] = create_host_record(h)

            win._handle_probe_batch(
                502,
                [
                    ("ok.local", ProbeResult("Connected", 10.0, packet_sent=True)),
                    ("slow.local", ProbeResult("Connected", 175.0, packet_sent=True)),
                    ("down.local", ProbeResult("No ICMP Reply", packet_sent=True)),
                ],
            )
            win.refresh_dashboard()

            self.assertEqual(win.filter_all_btn.text(), "All (3)")
            self.assertEqual(win.filter_online_btn.text(), "Online (2)")
            self.assertEqual(win.filter_degraded_btn.text(), "Degraded (1)")
            self.assertEqual(win.filter_down_btn.text(), "Down (1)")

            # Rising-edge events: high latency spike on slow.local + down on down.local
            self.assertEqual(len(win._event_log), 2)
            self.assertEqual(win.events_table.rowCount(), 2)
            self.assertIn("Events (2)", win.right_tabs.tabText(2))

            # Filter chips hide non-matching rows
            win.filter_down_btn.click()
            row_by_host = {win.table.item(r, 0).text(): r for r in range(win.table.rowCount())}
            self.assertFalse(win.table.isRowHidden(row_by_host["down.local"]))
            self.assertTrue(win.table.isRowHidden(row_by_host["ok.local"]))
            self.assertTrue(win.table.isRowHidden(row_by_host["slow.local"]))

            # Selecting a row populates embedded Inspector
            win.filter_all_btn.click()
            win.table.selectRow(row_by_host["ok.local"])
            self.app.processEvents()
            self.assertEqual(win.inspector_panel._host, "ok.local")
            self.assertEqual(win.inspector_panel._val_labels["min"].text(), "10.00 ms")
        finally:
            win.is_monitoring = False
            win.close()

    def test_panels_toggles_compact_density_and_chart_modes(self):
        from fping_linux_core import create_host_record

        win = self._make_win()
        try:
            # Config & Lower Panels collapse and restore cleanly
            win.toggle_config_btn.click()
            self.assertTrue(win._config_collapsed)
            self.assertFalse(win.config_card.isVisible())
            win.toggle_config_btn.click()
            self.assertFalse(win._config_collapsed)
            self.assertTrue(win.config_card.isVisible())

            win.toggle_lower_btn.click()
            self.assertTrue(win._lower_collapsed)
            self.assertFalse(win.lower_splitter.isVisible())
            win.toggle_lower_btn.click()
            self.assertFalse(win._lower_collapsed)

            # Row density toggle between 22px compact and 30px relaxed
            self.assertEqual(win.table.verticalHeader().defaultSectionSize(), 22)
            win.density_btn.click()
            self.assertEqual(win.table.verticalHeader().defaultSectionSize(), 30)
            win.density_btn.click()
            self.assertEqual(win.table.verticalHeader().defaultSectionSize(), 22)

            # Chart TRACE MODE: worst & selected + P95 line toggle
            win._run_id = 503
            win.is_monitoring = True
            win.hosts = [f"10.0.0.{i}" for i in range(1, 16)]
            batch = []
            for idx, h in enumerate(win.hosts, start=1):
                win.host_data[h] = create_host_record(h)
                batch.append((h, ProbeResult("Connected", float(idx * 5), packet_sent=True)))
            win._handle_probe_batch(503, batch)
            win.refresh_dashboard()

            self.assertEqual(len(win.chart.history), 15)
            win.chart_worst_btn.click()
            self.assertEqual(len(win.chart.history), 10)
            self.assertIn("10.0.0.15", win.chart.history)
            self.assertNotIn("10.0.0.1", win.chart.history)

            win.chart.set_selected_host("10.0.0.3")
            win.chart_sel_btn.click()
            self.assertEqual(list(win.chart.history.keys()), ["10.0.0.3"])

            win.p95_toggle_btn.click()
            self.assertFalse(win.chart._show_p95_line)
            win.p95_toggle_btn.click()
            self.assertTrue(win.chart._show_p95_line)
        finally:
            win.is_monitoring = False
            win.close()


if __name__ == "__main__":
    unittest.main()


