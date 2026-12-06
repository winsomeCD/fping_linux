"""
Verification script for fping_linux redesign and security controls
"""

import os
import sys
from pathlib import Path
from unittest.mock import patch
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from PySide6.QtWidgets import QApplication
from fping_linux import PingMonitorApp, _sanitize_csv_cell, _ensure_system_fonts
from fping_linux_probes import normalize_targets, ProbeResult


class TestVerification(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        cls.app = QApplication.instance()
        if cls.app is None:
            cls.app = QApplication(sys.argv)
        _ensure_system_fonts()

    def test_csv_sanitization(self):
        self.assertEqual(_sanitize_csv_cell("=cmd"), "'=cmd")
        self.assertEqual(_sanitize_csv_cell("+123"), "+123")
        self.assertEqual(_sanitize_csv_cell(-12.4), -12.4)
        self.assertEqual(_sanitize_csv_cell("@SUM(1+1)"), "'@SUM(1+1)")
        self.assertEqual(_sanitize_csv_cell("-dangerous_calc"), "'-dangerous_calc")
        self.assertEqual(_sanitize_csv_cell("normal_text"), "normal_text")

    def test_target_security(self):
        targets, dupes = normalize_targets("8.8.8.8, 1.1.1.1, 8.8.8.8")
        self.assertEqual(targets, ["8.8.8.8", "1.1.1.1"])
        self.assertEqual(dupes, 1)

        with self.assertRaises(ValueError):
            normalize_targets("test\x00evil.com")

        with self.assertRaises(ValueError):
            normalize_targets("a" * 260)

    def test_app_ui_and_telemetry(self):
        win = PingMonitorApp()
        win.show()
        win.resize(1200, 800)
        self.app.processEvents()

        self.assertEqual(win.card_fleet.lbl_val.text(), "0 Targets")
        self.assertEqual(win.card_reachability.lbl_val.text(), "100%")

        # Setup hosts and simulate telemetry with mocked background runner and message boxes
        win._fallback_notice_shown = True
        win._msg = lambda *args, **kwargs: None
        win.host_entry.setText("8.8.8.8, 1.1.1.1")
        with patch.object(win.probe_pool, "start"):
            win.toggle_monitoring()
        self.app.processEvents()
        win.refresh_dashboard()

        win._handle_probe_result(win._run_id, "8.8.8.8", ProbeResult("Connected", 14.5))
        win._handle_probe_result(win._run_id, "1.1.1.1", ProbeResult("No ICMP Reply", None))
        self.app.processEvents()
        win.refresh_dashboard()

        self.assertEqual(win.card_fleet.lbl_val.text(), "2 Targets")
        self.assertEqual(win.card_reachability.lbl_val.text(), "50.0%")

        # Grab dark and light mode screenshots into a temporary directory (no CWD pollution)
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            pix_dark = win.grab()
            dark_png = Path(tmpdir) / "ui_redesign_dark.png"
            self.assertTrue(pix_dark.save(str(dark_png)))

            # Toggle theme and verify
            initial_dark = win._is_dark
            win.toggle_theme()
            self.app.processEvents()
            self.assertEqual(win._is_dark, not initial_dark)

            # Grab toggled screenshot
            pix_light = win.grab()
            light_png = Path(tmpdir) / "ui_redesign_toggled.png"
            self.assertTrue(pix_light.save(str(light_png)))

        # Stop monitoring and reset
        win._confirm = lambda *args: False
        win.stop_monitoring()
        win.host_data.clear()
        win.update_footer_stats()
        self.assertEqual(win.card_fleet.lbl_val.text(), "0 Targets")
        win.close()

    def test_cidr_ui_workflow(self):
        win = PingMonitorApp()
        win.show()
        win.resize(1200, 800)
        self.app.processEvents()

        win._fallback_notice_shown = True
        win._msg = lambda *args, **kwargs: None
        # User enters CIDR in host input
        win.host_entry.setText("10.128.7.0/24")

        with patch.object(win.probe_pool, "start"):
            win.toggle_monitoring()
        self.app.processEvents()
        win.refresh_dashboard()

        # Check that 254 targets were generated internally
        self.assertEqual(len(win.hosts), 254)
        self.assertEqual(win.hosts[0], "10.128.7.1")
        self.assertEqual(win.hosts[-1], "10.128.7.254")

        # Check that user's host_entry text was NOT wiped or replaced with 254 items
        self.assertEqual(win.host_entry.text(), "10.128.7.0/24")

        # Fleet card shows 254 targets
        self.assertEqual(win.card_fleet.lbl_val.text(), "254 Targets")

        # Stop monitoring
        win._confirm = lambda *args: False
        win.stop_monitoring()
        self.app.processEvents()

        # host_entry remains clean CIDR
        self.assertEqual(win.host_entry.text(), "10.128.7.0/24")
        win.close()

    def test_all_tables_have_interactive_resizable_columns(self):
        from PySide6.QtWidgets import QHeaderView
        from fping_linux import DNSIssuesDialog

        win = PingMonitorApp()
        for tbl_name, tbl in (
            ("live telemetry table", win.table),
            ("down hosts table", win.down_table),
        ):
            hdr = tbl.horizontalHeader()
            for col in range(tbl.columnCount()):
                self.assertEqual(
                    hdr.sectionResizeMode(col),
                    QHeaderView.Interactive,
                    f"{tbl_name} col {col} should be user-adjustable (Interactive)",
                )
            hdr.resizeSection(0, 295)
            self.assertEqual(tbl.columnWidth(0), 295)

        win.refresh_dashboard()
        self.assertEqual(win.table.columnWidth(0), 295)
        self.assertEqual(win.down_table.columnWidth(0), 295)

        dns_dlg = DNSIssuesDialog(
            [("bad.example.invalid", {"last_status": "DNS Error", "dns_errors": 2, "last_failed": "12:00:00"})],
            dark=True,
        )
        dns_hdr = dns_dlg.table.horizontalHeader()
        for col in range(dns_dlg.table.columnCount()):
            self.assertEqual(
                dns_hdr.sectionResizeMode(col),
                QHeaderView.Interactive,
                f"DNSIssuesDialog.table col {col} should be user-adjustable (Interactive)",
            )
        dns_hdr.resizeSection(1, 180)
        self.assertEqual(dns_dlg.table.columnWidth(1), 180)
        dns_dlg.close()
        win.close()


if __name__ == "__main__":
    unittest.main()
