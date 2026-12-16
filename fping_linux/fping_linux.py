#!/usr/bin/env python3
"""
fping Linux Enhanced - High-Performance Multi-Host Network Monitor (Pure PySide6)
Native Linux fping Edition
"""

from collections import deque
import csv
import json
import math
import os
import re
import signal
import sys
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path

from PySide6.QtCore import Qt, Slot, Signal, QTimer, QPointF, QRectF, QThreadPool
from PySide6.QtGui import (
    QBrush, QColor, QFont, QPainter, QPen, QLinearGradient,
    QPainterPath, QPolygonF, QFontDatabase, QKeySequence,
)
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QLabel, QVBoxLayout, QHBoxLayout,
    QGridLayout, QSplitter, QFileDialog, QAbstractItemView, QHeaderView,
    QTableWidget, QTableWidgetItem, QLineEdit, QDialog, QTextEdit,
    QPushButton, QSpinBox, QDoubleSpinBox, QFrame, QMessageBox, QMenu,
    QStyledItemDelegate, QStyleOptionViewItem, QStyle, QTabWidget, QButtonGroup,
)
from fping_linux_core import (
    build_summary_info,
    compute_host_stats,
    create_host_record,
    export_report_csv as write_csv_report,
    export_report_xlsx as write_xlsx_report,
    export_summary_txt as write_summary_txt,
    get_dns_detected_time,
    is_down_status,
    record_probe_result,
    sanitize_csv_cell as _sanitize_csv_cell,
)
from fping_linux_probes import (
    NameLookupError,
    ProbeResult,
    ProbeTask,
    calculate_fping_timing,
    calculate_rfc3550_jitter,
    calculate_percentile,
    fping_available,
    normalize_targets,
)

_NUMERIC_RE = re.compile(r"[^0-9.+-]")


def _theme_tokens(dark: bool) -> dict[str, str]:
    """Return WCAG-compliant dark/light theme tokens for fping_linux NOC console."""
    if dark:
        return {
            "bg_main": "#0e1218",
            "bg_card": "#151b24",
            "bg_elevated": "#1d2431",
            "bg_hover": "#273143",
            "bg_pressed": "#131822",
            "bg_input": "#11161f",
            "bg_table": "#11161f",
            "bg_table_alt": "#151b26",
            "header_bg": "#1a212e",
            "text_main": "#f1f5f9",
            "text_muted": "#9aa4b5",
            "text_caption": "#8d98aa",
            "border_subtle": "rgba(255, 255, 255, 0.09)",
            "border_highlight": "rgba(255, 255, 255, 0.22)",
            "border_focus": "#3ecf8e",
            "grid": "rgba(255, 255, 255, 0.05)",
            "status_ok": "#3ecf8e",
            "status_warn": "#fbbf24",
            "status_err": "#fb7185",
            "status_info": "#38bdf8",
            "log_bg": "#0a0e14",
            "log_fg": "#38bdf8",
            "row_hover": "rgba(255, 255, 255, 0.05)",
            "row_selected": "rgba(62, 207, 142, 0.20)",
            "disabled_bg": "#151a22",
            "disabled_fg": "#7e8899",
            "scroll_handle": "#2b3446",
            "scroll_hover": "#424f68",
            "accent": "#3ecf8e",
            "accent_hover": "#34b27b",
            "accent_pressed": "#2a9666",
        }
    return {
        "bg_main": "#f4f6f9",
        "bg_card": "#ffffff",
        "bg_elevated": "#eef2f6",
        "bg_hover": "#e2e8f0",
        "bg_pressed": "#cbd5e1",
        "bg_input": "#ffffff",
        "bg_table": "#ffffff",
        "bg_table_alt": "#f8fafc",
        "header_bg": "#f1f5f9",
        "text_main": "#0f172a",
        "text_muted": "#525e70",
        "text_caption": "#5b6677",
        "border_subtle": "rgba(15, 23, 42, 0.10)",
        "border_highlight": "rgba(15, 23, 42, 0.22)",
        "border_focus": "#059669",
        "grid": "rgba(15, 23, 42, 0.05)",
        "status_ok": "#059669",
        "status_warn": "#b45309",
        "status_err": "#be123c",
        "status_info": "#0284c7",
        "log_bg": "#ffffff",
        "log_fg": "#0284c7",
        "row_hover": "rgba(15, 23, 42, 0.04)",
        "row_selected": "rgba(5, 150, 105, 0.14)",
        "disabled_bg": "#e2e8f0",
        "disabled_fg": "#64748b",
        "scroll_handle": "#cbd5e1",
        "scroll_hover": "#94a3b8",
        "accent": "#059669",
        "accent_hover": "#047857",
        "accent_pressed": "#065f46",
    }


def _ensure_system_fonts():
    """Ensure standard system fonts are loaded in headless / offscreen QPA environments across OSes (Windows, Linux, macOS)."""
    if not QFontDatabase.families():
        import platform
        system = platform.system()
        if system == "Windows":
            fonts_dir = Path(os.environ.get("WINDIR", "C:\\Windows")) / "Fonts"
            for font_file in (
                "segoeui.ttf", "segoeuib.ttf", "segoeuii.ttf",
                "seguisym.ttf", "consola.ttf", "consolab.ttf", "arial.ttf"
            ):
                p = fonts_dir / font_file
                if p.exists():
                    QFontDatabase.addApplicationFont(str(p))
        elif system == "Linux":
            for font_dir in (
                Path("/usr/share/fonts"),
                Path("/usr/local/share/fonts"),
                Path.home() / ".local/share/fonts",
                Path.home() / ".fonts",
            ):
                if font_dir.exists():
                    for ext in ("*.ttf", "*.otf"):
                        for f in font_dir.rglob(ext):
                            QFontDatabase.addApplicationFont(str(f))
                            if len(QFontDatabase.families()) >= 5:
                                break
                        if len(QFontDatabase.families()) >= 5:
                            break


class SortableTableWidgetItem(QTableWidgetItem):
    """Sort numbers by value using direct numeric data while preserving text sorting."""

    def __init__(self, text: str, numeric: bool = False, sort_value: float | None = None):
        super().__init__(text)
        self.numeric = numeric
        if sort_value is not None:
            self.setData(Qt.UserRole, sort_value)
        elif numeric:
            clean = _NUMERIC_RE.sub("", text)
            try:
                self.setData(Qt.UserRole, float(clean))
            except (ValueError, TypeError):
                self.setData(Qt.UserRole, float("inf") if text in ("—", "-", "n/a") else 0.0)

    def set_value(self, text: str, sort_value: float | None = None):
        if sort_value is not None:
            self.setData(Qt.UserRole, sort_value)
        elif self.numeric:
            clean = _NUMERIC_RE.sub("", text)
            try:
                self.setData(Qt.UserRole, float(clean))
            except (ValueError, TypeError):
                self.setData(Qt.UserRole, float("inf") if text in ("—", "-", "n/a") else 0.0)
        if self.text() != text:
            self.setText(text)

    def __lt__(self, other: object) -> bool:
        if self.numeric and getattr(other, "numeric", False):
            v_self = self.data(Qt.UserRole)
            v_other = getattr(other, "data", lambda r: None)(Qt.UserRole)
            if v_self is not None and v_other is not None:
                try:
                    return float(v_self) < float(v_other)
                except (ValueError, TypeError):
                    pass
            # Fallback if UserRole not set
            s_text = self.text()
            o_text = getattr(other, "text", lambda: "")()
            left = _NUMERIC_RE.sub("", s_text)
            right = _NUMERIC_RE.sub("", o_text)
            try:
                return float(left) < float(right)
            except (ValueError, TypeError):
                pass
        return self.text().casefold() < str(getattr(other, "text", lambda: "")()).casefold()


# ---------------------------------------------------------------------------
# Host Detail Dialog
# ---------------------------------------------------------------------------
class HostDetailDialog(QDialog):
    def __init__(self, host, data, dark=True, parent=None):
        super().__init__(parent)
        self.host = host
        self.data = data
        self._dark = dark
        self.setWindowTitle(f"Host Inspection — {host}")
        self.resize(680, 560)
        self._build_ui()
        self._apply_style()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 22, 22, 22)
        layout.setSpacing(14)

        # Header Row with Target and Status Capsule
        header_row = QHBoxLayout()
        header_row.setSpacing(10)

        target_badge = QLabel("TARGET")
        target_badge.setObjectName("badgeLabel")
        target_badge.setTextFormat(Qt.PlainText)
        header_row.addWidget(target_badge)

        header = QLabel(self.host)
        header.setTextFormat(Qt.PlainText)
        header.setObjectName("detailTitle")
        header_row.addWidget(header, 1)

        raw_status = self.data.get("last_status")
        status = raw_status if raw_status else "Queued"
        if status == "Connected":
            status_color = "#3ecf8e" if self._dark else "#16a34a"
            status_bg = "rgba(62, 207, 142, 0.12)" if self._dark else "#dcfce7"
            status_border = "rgba(62, 207, 142, 0.35)" if self._dark else "#86efac"
        elif status in ("Queued", "Idle"):
            status_color = "#9ca3af" if self._dark else "#64748b"
            status_bg = "rgba(156, 163, 175, 0.12)" if self._dark else "#f1f5f9"
            status_border = "rgba(156, 163, 175, 0.30)" if self._dark else "#cbd5e1"
        elif status in ("No ICMP Reply", "DNS Error"):
            status_color = "#fbbf24" if self._dark else "#d97706"
            status_bg = "rgba(251, 191, 36, 0.12)" if self._dark else "#fef3c7"
            status_border = "rgba(251, 191, 36, 0.35)" if self._dark else "#fde68a"
        else:
            status_color = "#f43f5e" if self._dark else "#e11d48"
            status_bg = "rgba(244, 63, 94, 0.12)" if self._dark else "#ffe4e6"
            status_border = "rgba(244, 63, 94, 0.35)" if self._dark else "#fecdd3"

        self.status_pill = QLabel(f"● {status}")
        self.status_pill.setTextFormat(Qt.PlainText)
        self.status_pill.setStyleSheet(
            f"background: {status_bg}; color: {status_color}; border: 1px solid {status_border}; "
            "border-radius: 6px; font-weight: 700; font-size: 11px; padding: 4px 12px; "
            'font-family: -apple-system, "Segoe UI", "Ubuntu", sans-serif;'
        )
        header_row.addWidget(self.status_pill)
        layout.addLayout(header_row)

        # Metric Stats Cards (3x4 Grid with clean elevated containers)
        stats_frame = QFrame()
        stats_frame.setObjectName("detailStatsFrame")
        stats_layout = QGridLayout(stats_frame)
        stats_layout.setContentsMargins(12, 12, 12, 12)
        stats_layout.setSpacing(10)

        stats = self._compute_stats_list()

        self._stat_val_labels = {}
        for i, (label, value) in enumerate(stats):
            row, col = i // 4, i % 4
            cell = QFrame()
            cell.setObjectName("detailStatCell")
            cell_layout = QVBoxLayout(cell)
            cell_layout.setContentsMargins(10, 8, 10, 8)
            cell_layout.setSpacing(3)

            lbl = QLabel(label.upper())
            lbl.setTextFormat(Qt.PlainText)
            lbl.setObjectName("detailStatLabel")

            val = QLabel(str(value))
            val.setTextFormat(Qt.PlainText)
            val.setObjectName("detailStatValue")
            self._stat_val_labels[label] = val

            cell_layout.addWidget(lbl)
            cell_layout.addWidget(val)
            stats_layout.addWidget(cell, row, col)

        layout.addWidget(stats_frame)

        has_down = bool(self.data.get("last_down_time") and self.data.get("last_down_time") != "-")
        last_up = self.data.get("last_up_time", "-")
        up_suffix = f"   •   Last Up: {last_up}" if last_up and last_up != "-" else ""
        self.down_banner = QFrame()
        self.down_banner.setObjectName("detailDownBanner")
        down_layout = QHBoxLayout(self.down_banner)
        down_layout.setContentsMargins(12, 8, 12, 8)
        self.down_lbl = QLabel(
            f"⚠️ Last Down Event Recorded: {self.data.get('last_down_time', '-')}{up_suffix}"
        )
        self.down_lbl.setTextFormat(Qt.PlainText)
        self.down_lbl.setObjectName("detailDownLabel")
        down_layout.addWidget(self.down_lbl)
        self.down_banner.setVisible(has_down)
        layout.addWidget(self.down_banner)

        timeline_title = QLabel("TELEMETRY LOG STREAM (LAST 50 PROBES):")
        timeline_title.setTextFormat(Qt.PlainText)
        timeline_title.setObjectName("sectionCaption")
        layout.addWidget(timeline_title)

        self.log_text = QTextEdit()
        self.log_text.setReadOnly(True)
        self.log_text.setMaximumHeight(210)
        logs = self.data.get("timeline_stats", [])
        self.log_text.setText("\n".join(logs[-50:]) if logs else "No timeline logs available.")
        layout.addWidget(self.log_text)

        btn_layout = QHBoxLayout()
        btn_layout.addStretch()
        close_btn = QPushButton("Close")
        close_btn.setObjectName("secondaryBtn")
        close_btn.setFixedHeight(34)
        close_btn.setMinimumWidth(100)
        close_btn.clicked.connect(self.accept)
        btn_layout.addWidget(close_btn)
        layout.addLayout(btn_layout)

        self._refresh_timer = QTimer(self)
        self._refresh_timer.setInterval(1000)
        self._refresh_timer.timeout.connect(self._refresh_live_data)
        self._refresh_timer.start()

    def _compute_stats_list(self) -> list[tuple[str, object]]:
        sent, received, loss_pct, min_lat, max_lat, avg_lat = compute_host_stats(self.data)
        valid_latencies = [l for l in self.data.get("latencies", []) if l is not None and l >= 0]
        if min_lat is None and valid_latencies:
            min_lat = min(valid_latencies)
            max_lat = max(valid_latencies)
            avg_lat = sum(valid_latencies) / len(valid_latencies)
        stats: list[tuple[str, object]] = [
            ("Packets Sent", sent),
            ("Packets Received", received),
            ("Packet Loss", f"{loss_pct}%" if loss_pct is not None else "n/a"),
            ("Recent Samples", len(valid_latencies)),
        ]
        if min_lat is not None:
            rfc_jitter = calculate_rfc3550_jitter(valid_latencies)
            p95_val = calculate_percentile(valid_latencies, 95.0)
            p99_val = calculate_percentile(valid_latencies, 99.0)
            stats.extend([
                ("Min Latency", f"{min_lat:.2f} ms"),
                ("Max Latency", f"{max_lat:.2f} ms"),
                ("Avg Latency", f"{avg_lat:.2f} ms"),
                ("RFC Jitter", f"{rfc_jitter:.2f} ms"),
                ("P95 Latency", f"{p95_val:.2f} ms"),
                ("P99 Latency", f"{p99_val:.2f} ms"),
            ])
        else:
            stats.extend([
                ("Min Latency", "—"),
                ("Max Latency", "—"),
                ("Avg Latency", "—"),
                ("RFC Jitter", "—"),
                ("P95 Latency", "—"),
                ("P99 Latency", "—"),
            ])
        stats.extend([
            ("Down Events", self.data.get("down_events", 0)),
            ("Max Fail Streak", self.data.get("max_consecutive_fails", self.data.get("consecutive_fails", 0))),
        ])
        return stats

    def _refresh_live_data(self):
        parent = self.parent()
        if not parent or not hasattr(parent, "host_data"):
            return
        live = parent.host_data.get(self.host)
        if not live:
            return
        self.data = live
        raw_status = self.data.get("last_status")
        status = raw_status if raw_status else "Queued"
        if status == "Connected":
            status_color = "#3ecf8e" if self._dark else "#16a34a"
            status_bg = "rgba(62, 207, 142, 0.12)" if self._dark else "#dcfce7"
            status_border = "rgba(62, 207, 142, 0.35)" if self._dark else "#86efac"
        elif status in ("Queued", "Idle"):
            status_color = "#9ca3af" if self._dark else "#64748b"
            status_bg = "rgba(156, 163, 175, 0.12)" if self._dark else "#f1f5f9"
            status_border = "rgba(156, 163, 175, 0.30)" if self._dark else "#cbd5e1"
        elif status in ("No ICMP Reply", "DNS Error"):
            status_color = "#fbbf24" if self._dark else "#d97706"
            status_bg = "rgba(251, 191, 36, 0.12)" if self._dark else "#fef3c7"
            status_border = "rgba(251, 191, 36, 0.35)" if self._dark else "#fde68a"
        else:
            status_color = "#f43f5e" if self._dark else "#e11d48"
            status_bg = "rgba(244, 63, 94, 0.12)" if self._dark else "#ffe4e6"
            status_border = "rgba(244, 63, 94, 0.35)" if self._dark else "#fecdd3"

        self.status_pill.setText(f"● {status}")
        self.status_pill.setStyleSheet(
            f"background: {status_bg}; color: {status_color}; border: 1px solid {status_border}; "
            "border-radius: 6px; font-weight: 700; font-size: 11px; padding: 4px 12px; "
            'font-family: -apple-system, "Segoe UI", "Ubuntu", sans-serif;'
        )

        for k, v in self._compute_stats_list():
            if k in self._stat_val_labels:
                self._stat_val_labels[k].setText(str(v))

        has_down = bool(self.data.get("last_down_time") and self.data.get("last_down_time") != "-")
        if self.down_banner is not None:
            self.down_banner.setVisible(has_down)
            if has_down and self.down_lbl is not None:
                last_up = self.data.get("last_up_time", "-")
                up_suffix = f"   •   Last Up: {last_up}" if last_up and last_up != "-" else ""
                self.down_lbl.setText(f"⚠️ Last Down Event Recorded: {self.data['last_down_time']}{up_suffix}")

        logs = self.data.get("timeline_stats", [])
        new_text = "\n".join(logs[-50:]) if logs else "No timeline logs available."
        if self.log_text.toPlainText() != new_text:
            self.log_text.setText(new_text)
            self.log_text.verticalScrollBar().setValue(self.log_text.verticalScrollBar().maximum())

    def done(self, result):
        if hasattr(self, "_refresh_timer"):
            self._refresh_timer.stop()
        self.deleteLater()
        super().done(result)

    def closeEvent(self, event):
        if hasattr(self, "_refresh_timer"):
            self._refresh_timer.stop()
        super().closeEvent(event)

    def _apply_style(self):
        dark = self._dark
        bg = "#14171f" if dark else "#f8f9fa"
        surface = "#1c202b" if dark else "#ffffff"
        cell_bg = "#242938" if dark else "#f1f3f5"
        text = "#f4f4f5" if dark else "#18181b"
        muted = "#9ca3af" if dark else "#52525b"
        border = "rgba(255, 255, 255, 0.08)" if dark else "rgba(0, 0, 0, 0.08)"
        border_highlight = "rgba(62, 207, 142, 0.28)" if dark else "rgba(22, 163, 74, 0.25)"
        btn_bg = "#242938" if dark else "#f1f3f5"
        self.setStyleSheet(f"""
            QDialog {{
                background-color: {bg};
                color: {text};
                font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Inter", "Ubuntu", "Liberation Sans", "DejaVu Sans", sans-serif;
            }}
            QLabel#badgeLabel {{
                background-color: {"rgba(62, 207, 142, 0.15)" if dark else "#dcfce7"};
                color: {"#3ecf8e" if dark else "#15803d"};
                border: 1px solid {"rgba(62, 207, 142, 0.35)" if dark else "#86efac"};
                border-radius: 5px;
                padding: 3px 8px;
                font-size: 10px;
                font-weight: 700;
                letter-spacing: 0.6px;
            }}
            QLabel#detailTitle {{
                font-size: 16px;
                font-weight: 700;
                letter-spacing: -0.02em;
                color: {text};
                font-family: "JetBrains Mono", "Ubuntu Mono", "Liberation Mono", "Consolas", monospace;
                background: transparent;
            }}
            QFrame#detailStatsFrame {{
                background-color: {surface};
                border: 1px solid {border};
                border-radius: 10px;
            }}
            QFrame#detailStatCell {{
                background-color: {cell_bg};
                border: 1px solid {border};
                border-radius: 7px;
            }}
            QLabel#detailStatLabel {{
                color: {muted};
                font-size: 9px;
                font-weight: 600;
                letter-spacing: 0.5px;
                background: transparent;
            }}
            QLabel#detailStatValue {{
                color: {text};
                font-weight: 700;
                font-size: 13px;
                font-family: "JetBrains Mono", "Ubuntu Mono", "Liberation Mono", "Consolas", monospace;
                background: transparent;
            }}
            QFrame#detailDownBanner {{
                background-color: {"rgba(244, 63, 94, 0.12)" if dark else "#ffe4e6"};
                border: 1px solid {"rgba(244, 63, 94, 0.35)" if dark else "#fecdd3"};
                border-radius: 7px;
            }}
            QLabel#detailDownLabel {{
                color: {"#f43f5e" if dark else "#e11d48"};
                font-size: 12px;
                font-weight: 600;
                background: transparent;
            }}
            QLabel#sectionCaption {{
                color: {muted};
                font-size: 10px;
                font-weight: 600;
                letter-spacing: 0.5px;
                text-transform: uppercase;
                background: transparent;
            }}
            QTextEdit {{
                background-color: {"#0a0c0f" if dark else "#ffffff"};
                color: {"#00e5ff" if dark else "#0284c7"};
                border: 1px solid {border};
                border-radius: 7px;
                padding: 10px;
                font-family: "JetBrains Mono", "Ubuntu Mono", "Liberation Mono", "Consolas", monospace;
                font-size: 11px;
            }}
            QPushButton#secondaryBtn {{
                background-color: {btn_bg};
                color: {text};
                border: 1px solid {border};
                border-radius: 7px;
                font-weight: 500;
                font-size: 12px;
                padding: 6px 18px;
            }}
            QPushButton#secondaryBtn:hover {{
                border-color: {border_highlight};
                background-color: {"#242934" if dark else "#dee2e6"};
            }}
        """)


# ---------------------------------------------------------------------------
# DNS Issues Inspector Modal
# ---------------------------------------------------------------------------
class DNSIssuesDialog(QDialog):
    """Inspector modal for hostnames that failed DNS resolution and were isolated from probing."""

    def __init__(
        self,
        dns_issues: list[tuple[str, dict]],
        dark: bool = True,
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        self.dns_issues = list(dns_issues)
        self._dark = dark
        self.setWindowTitle("DNS Resolution Failures — Isolated Targets")
        self.resize(780, 500)
        self.setMinimumSize(620, 380)
        self._build_ui()
        self._apply_style()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)

        # Header Row
        header_row = QHBoxLayout()
        header_row.setSpacing(10)

        badge = QLabel("DNS FAILURES")
        badge.setObjectName("badgeLabel")
        badge.setTextFormat(Qt.PlainText)
        header_row.addWidget(badge)

        title = QLabel("Unresolved Hostnames")
        title.setObjectName("dnsDialogTitle")
        title.setTextFormat(Qt.PlainText)
        header_row.addWidget(title)
        header_row.addStretch()

        self.counter_label = QLabel(
            f"Total: {len(self.dns_issues)} host{'s' if len(self.dns_issues) != 1 else ''}"
        )
        self.counter_label.setObjectName("counterLabel")
        self.counter_label.setTextFormat(Qt.PlainText)
        header_row.addWidget(self.counter_label)
        layout.addLayout(header_row)

        desc = QLabel(
            "The following target hostnames could not be resolved to an IP address after multiple DNS verification checks. "
            "To conserve resources, avoid high-frequency lookup thrashing, and maintain telemetry precision, they have been "
            "isolated from active probing and excluded from the Live Telemetry table and latency chart."
        )
        desc.setWordWrap(True)
        desc.setObjectName("dnsDialogSubtitle")
        desc.setTextFormat(Qt.PlainText)
        layout.addWidget(desc)

        # Search / Filter Bar
        search_row = QHBoxLayout()
        search_row.setSpacing(8)
        filter_lbl = QLabel("Filter:")
        filter_lbl.setObjectName("mutedLabel")
        filter_lbl.setTextFormat(Qt.PlainText)
        search_row.addWidget(filter_lbl)

        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText("Filter hostnames or error details...")
        self.search_box.setClearButtonEnabled(True)
        self.search_box.textChanged.connect(self._filter_table)
        search_row.addWidget(self.search_box)
        layout.addLayout(search_row)

        # Issues Table
        self.table = QTableWidget()
        self.table.setColumnCount(4)
        self.table.setHorizontalHeaderLabels([
            "Target Hostname",
            "Status",
            "Error Details",
            "Detected At",
        ])
        self.table.setAlternatingRowColors(False)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.setShowGrid(True)

        self.table.setHorizontalScrollMode(QAbstractItemView.ScrollPerPixel)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.Interactive)
        header.setStretchLastSection(True)
        for col_idx, width in enumerate((200, 110, 260, 160)):
            self.table.setColumnWidth(col_idx, width)

        self._populate_table()
        layout.addWidget(self.table, 1)

        # Footer Actions
        footer = QHBoxLayout()
        footer.setSpacing(10)

        self.feedback_label = QLabel("")
        self.feedback_label.setObjectName("feedbackLabel")
        self.feedback_label.setTextFormat(Qt.PlainText)
        footer.addWidget(self.feedback_label)
        footer.addStretch()

        self.copy_btn = QPushButton("Copy Hostnames")
        self.copy_btn.setObjectName("secondaryBtn")
        self.copy_btn.setToolTip("Copy hostnames to clipboard (selected or all filtered)")
        self.copy_btn.clicked.connect(self.copy_hostnames)
        footer.addWidget(self.copy_btn)

        self.export_btn = QPushButton("Export List…")
        self.export_btn.setObjectName("secondaryBtn")
        self.export_btn.setToolTip("Save unresolved hostnames report to CSV or TXT")
        self.export_btn.clicked.connect(self.export_issues)
        footer.addWidget(self.export_btn)

        close_btn = QPushButton("Close")
        close_btn.setObjectName("primaryBtn")
        close_btn.clicked.connect(self.accept)
        close_btn.setDefault(True)
        footer.addWidget(close_btn)

        layout.addLayout(footer)

    def _populate_table(self):
        self.table.setSortingEnabled(False)
        self.table.setRowCount(0)
        dark = self._dark
        text_color = QColor("#f4f4f5" if dark else "#09090b")
        bg_color = QColor("#121215" if dark else "#ffffff")
        mono_font = QFont("JetBrains Mono", 10)
        mono_font.setFamilies(["JetBrains Mono", "Geist Mono", "Consolas", "Courier New"])
        mono_font.setStyleHint(QFont.Monospace)

        for host, data in self.dns_issues:
            row = self.table.rowCount()
            self.table.insertRow(row)

            err_text = data.get("last_error") or "Name lookup failed after multiple checks"
            timestamp = get_dns_detected_time(data)
            if not timestamp or timestamp == "-":
                timestamp = data.get("last_failed") or "-"

            col_host = SortableTableWidgetItem(host)
            col_host.setForeground(text_color)
            col_host.setBackground(bg_color)
            col_host.setFont(mono_font)
            col_host.setTextAlignment(Qt.AlignLeft | Qt.AlignVCenter)
            self.table.setItem(row, 0, col_host)

            col_status = SortableTableWidgetItem("DNS Error")
            col_status.setForeground(QColor("#fbbf24" if dark else "#b45309"))
            col_status.setBackground(bg_color)
            col_status.setTextAlignment(Qt.AlignCenter)
            self.table.setItem(row, 1, col_status)

            col_err = SortableTableWidgetItem(err_text)
            col_err.setForeground(QColor("#94a3b8" if dark else "#64748b"))
            col_err.setBackground(bg_color)
            col_err.setToolTip(err_text)
            col_err.setTextAlignment(Qt.AlignLeft | Qt.AlignVCenter)
            self.table.setItem(row, 2, col_err)

            col_time = SortableTableWidgetItem(str(timestamp))
            col_time.setForeground(text_color)
            col_time.setBackground(bg_color)
            col_time.setFont(mono_font)
            col_time.setTextAlignment(Qt.AlignCenter)
            self.table.setItem(row, 3, col_time)

        self.table.setSortingEnabled(True)

    def _filter_table(self, query: str):
        query = query.strip().lower()
        visible_count = 0
        for row in range(self.table.rowCount()):
            host_item = self.table.item(row, 0)
            err_item = self.table.item(row, 2)
            matches = True
            if query:
                host_str = host_item.text().lower() if host_item else ""
                err_str = err_item.text().lower() if err_item else ""
                matches = query in host_str or query in err_str
            self.table.setRowHidden(row, not matches)
            if matches:
                visible_count += 1
        total = len(self.dns_issues)
        if query:
            self.counter_label.setText(f"Showing {visible_count} of {total} failed hosts")
        else:
            self.counter_label.setText(f"Total: {total} host{'s' if total != 1 else ''}")

    def copy_hostnames(self):
        selected_indexes = self.table.selectionModel().selectedRows()
        if selected_indexes:
            hosts = [
                self.table.item(idx.row(), 0).text()
                for idx in selected_indexes
                if self.table.item(idx.row(), 0)
            ]
            desc = f"{len(hosts)} selected hostname{'s' if len(hosts) != 1 else ''}"
        else:
            hosts = []
            for row in range(self.table.rowCount()):
                if not self.table.isRowHidden(row):
                    item = self.table.item(row, 0)
                    if item:
                        hosts.append(item.text())
            desc = f"{len(hosts)} hostname{'s' if len(hosts) != 1 else ''}"

        if not hosts:
            self.feedback_label.setText("No hostnames to copy.")
            self.feedback_label.setStyleSheet("color: #94a3b8; font-size: 11px;")
            return

        text = "\n".join(hosts)
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(text)
            self.feedback_label.setText(f"✓ Copied {desc} to clipboard")
            self.feedback_label.setStyleSheet("color: #10b981; font-weight: 600; font-size: 11px;")
            QTimer.singleShot(4000, self, lambda: self.feedback_label.setText(""))

    def export_issues(self):
        if not self.dns_issues:
            QMessageBox.information(self, "Export", "No DNS issues to export.")
            return
        default_name = f"dns_issues_{time.strftime('%Y%m%d_%H%M%S')}.csv"
        path, sel_filter = QFileDialog.getSaveFileName(
            self,
            "Export DNS Issues",
            default_name,
            "CSV Files (*.csv);;Text Files (*.txt);;All Files (*)",
        )
        if not path:
            return
        try:
            is_csv = path.lower().endswith(".csv") or ("CSV" in sel_filter and not path.lower().endswith(".txt"))
            if is_csv and not path.lower().endswith(".csv"):
                path += ".csv"
            elif not is_csv and not path.lower().endswith(".txt"):
                path += ".txt"
            visible_rows = [
                row for row in range(self.table.rowCount()) if not self.table.isRowHidden(row)
            ]
            out_path = Path(path)
            tmp_path = None
            try:
                with tempfile.NamedTemporaryFile(
                    "w",
                    newline="" if is_csv else None,
                    encoding="utf-8-sig" if is_csv else "utf-8",
                    dir=out_path.parent,
                    prefix=f".{out_path.name}.",
                    suffix=".tmp",
                    delete=False,
                ) as f:
                    tmp_path = Path(f.name)
                    if is_csv:
                        writer = csv.writer(f)
                        writer.writerow([
                            "Target Hostname",
                            "Status",
                            "Error Details",
                            "Detected Timestamp",
                        ])
                        for row in visible_rows:
                            writer.writerow([
                                _sanitize_csv_cell(self.table.item(row, 0).text() if self.table.item(row, 0) else ""),
                                _sanitize_csv_cell(self.table.item(row, 1).text() if self.table.item(row, 1) else ""),
                                _sanitize_csv_cell(self.table.item(row, 2).text() if self.table.item(row, 2) else ""),
                                _sanitize_csv_cell(self.table.item(row, 3).text() if self.table.item(row, 3) else ""),
                            ])
                    else:
                        f.write(
                            f"# DNS Resolution Failures Report — {time.strftime('%Y-%m-%d %H:%M:%S')}\n"
                        )
                        f.write(
                            f"# Unresolved targets exported: {len(visible_rows)} (of {len(self.dns_issues)} total)\n\n"
                        )
                        f.write(
                            f"{'Target Hostname':<30} | {'Status':<12} | {'Detected At':<20} | {'Error Details'}\n"
                        )
                        f.write("-" * 95 + "\n")
                        for row in visible_rows:
                            h = self.table.item(row, 0).text() if self.table.item(row, 0) else ""
                            s = self.table.item(row, 1).text() if self.table.item(row, 1) else ""
                            e = self.table.item(row, 2).text() if self.table.item(row, 2) else ""
                            t = self.table.item(row, 3).text() if self.table.item(row, 3) else ""
                            f.write(f"{h:<30} | {s:<12} | {t:<20} | {e}\n")
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp_path, out_path)
                tmp_path = None
            finally:
                if tmp_path is not None:
                    tmp_path.unlink(missing_ok=True)
            self.feedback_label.setText("✓ Report successfully exported")
            self.feedback_label.setStyleSheet("color: #10b981; font-weight: 600; font-size: 11px;")
            QTimer.singleShot(4000, self, lambda: self.feedback_label.setText(""))
        except Exception as e:
            QMessageBox.critical(self, "Export Error", f"Failed to save DNS issues list:\n{e}")

    def _apply_style(self):
        dark = self._dark
        bg = "#14171f" if dark else "#f8fafc"
        surface = "#1c202b" if dark else "#ffffff"
        elevated = "#242938" if dark else "#f1f5f9"
        text = "#ededed" if dark else "#0f172a"
        muted = "#8c94a0" if dark else "#64748b"
        border = "rgba(255, 255, 255, 0.08)" if dark else "rgba(15, 23, 42, 0.08)"
        border_highlight = "rgba(255, 255, 255, 0.16)" if dark else "rgba(15, 23, 42, 0.16)"
        header_bg = "#212634" if dark else "#f1f5f9"
        grid = "rgba(255, 255, 255, 0.04)" if dark else "rgba(15, 23, 42, 0.04)"
        primary = "#3ecf8e" if dark else "#059669"
        primary_hover = "#34b27b" if dark else "#047857"

        self.setStyleSheet(f"""
            QDialog {{
                background-color: {bg};
                color: {text};
                font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Inter", "Ubuntu", "Liberation Sans", "DejaVu Sans", sans-serif;
            }}
            QLabel#badgeLabel {{
                background-color: {"rgba(251, 191, 36, 0.12)" if dark else "#fef3c7"};
                color: {"#fbbf24" if dark else "#b45309"};
                border: 1px solid {"rgba(251, 191, 36, 0.30)" if dark else "#f59e0b"};
                border-radius: 6px;
                padding: 2px 8px;
                font-size: 10px;
                font-weight: 700;
                letter-spacing: 0.5px;
            }}
            QLabel#dnsDialogTitle {{
                font-size: 15px;
                font-weight: 700;
                letter-spacing: -0.02em;
                color: {text};
            }}
            QLabel#dnsDialogSubtitle {{
                color: {muted};
                font-size: 12px;
                line-height: 1.4;
            }}
            QLabel#counterLabel {{
                color: {muted};
                font-size: 12px;
                font-weight: 600;
            }}
            QLabel#mutedLabel {{
                color: {muted};
                font-size: 12px;
            }}
            QLineEdit {{
                background-color: {surface};
                color: {text};
                border: 1px solid {border};
                border-radius: 7px;
                padding: 6px 10px;
                font-size: 12px;
            }}
            QLineEdit:focus {{
                border-color: {primary};
            }}
            QTableWidget {{
                background-color: {surface};
                alternate-background-color: {elevated};
                color: {text};
                gridline-color: {grid};
                border: 1px solid {border};
                border-radius: 8px;
                outline: none;
            }}
            QTableWidget::item {{
                padding: 6px 8px;
                border: none;
            }}
            QTableWidget::item:selected {{
                background-color: {"#2d3446" if dark else "#e2e8f0"};
                color: {text};
            }}
            QHeaderView::section {{
                background-color: {header_bg};
                color: {muted};
                border: none;
                border-bottom: 1px solid {border};
                padding: 6px 10px;
                font-size: 10px;
                font-weight: 700;
                letter-spacing: 0.05em;
                text-transform: uppercase;
            }}
            QPushButton#secondaryBtn {{
                background-color: {elevated};
                color: {text};
                border: 1px solid {border};
                border-radius: 7px;
                font-weight: 600;
                padding: 6px 16px;
                font-size: 12px;
            }}
            QPushButton#secondaryBtn:hover {{
                border-color: {border_highlight};
                background-color: {"#2d3446" if dark else "#e2e8f0"};
            }}
            QPushButton#primaryBtn {{
                background-color: {primary};
                color: #0b0d11;
                border: none;
                border-radius: 7px;
                font-weight: 700;
                padding: 6px 18px;
                font-size: 12px;
            }}
            QPushButton#primaryBtn:hover {{
                background-color: {primary_hover};
            }}
        """)


# ---------------------------------------------------------------------------
# Latency Chart
# ---------------------------------------------------------------------------
class LatencyChart(QWidget):
    host_clicked = Signal(str)
    MAX_HOSTS = 20
    COLORS_DARK = [
        "#3ecf8e",  # 1. Supabase Emerald
        "#00e5ff",  # 2. Cyber Cyan
        "#fbbf24",  # 3. Warm Amber
        "#f43f5e",  # 4. Precision Rose
        "#a855f7",  # 5. Vivid Purple
        "#38bdf8",  # 6. Electric Sky
        "#34d399",  # 7. Fresh Mint
        "#f97316",  # 8. Vibrant Tangerine
        "#e879f9",  # 9. Neon Fuchsia
        "#818cf8",  # 10. Electric Indigo
        "#4ade80",  # 11. Spring Green
        "#2dd4bf",  # 12. Aqua Teal
        "#fb7185",  # 13. Coral Rose
        "#c084fc",  # 14. Soft Lavender
        "#facc15",  # 15. Bright Canary
        "#67e8f9",  # 16. Ice Cyan
        "#a3e635",  # 17. Electric Lime
        "#fda4af",  # 18. Pale Rose
        "#93c5fd",  # 19. Cornflower Blue
        "#94a3b8",  # 20. Crisp Slate
    ]
    COLORS_LIGHT = [
        "#059669",  # 1. Deep Emerald
        "#0891b2",  # 2. Deep Cyan
        "#d97706",  # 3. Warm Amber
        "#e11d48",  # 4. Precision Rose
        "#7e22ce",  # 5. Purple
        "#0284c7",  # 6. Deep Sky
        "#047857",  # 7. Forest Mint
        "#ea580c",  # 8. Vivid Tangerine
        "#c026d3",  # 9. Fuchsia
        "#4f46e5",  # 10. Electric Indigo
        "#16a34a",  # 11. Forest Green
        "#0f766e",  # 12. Deep Teal
        "#be123c",  # 13. Deep Crimson
        "#6b21a8",  # 14. Deep Violet
        "#b45309",  # 15. Ochre Amber
        "#0369a1",  # 16. Ocean Blue
        "#4d7c0f",  # 17. Deep Olive
        "#9f1239",  # 18. Deep Ruby
        "#1d4ed8",  # 19. Royal Blue
        "#475569",  # 20. Steel Slate
    ]
    LINE_STYLES = (Qt.SolidLine, Qt.DashLine, Qt.DashDotLine)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.history = {}
        self.max_points = 60
        self._dark = True
        self.total_candidates = 0
        self._host_color_map: dict[str, int] = {}
        self._next_color_idx = 0
        self._selected_host: str | None = None
        self._hover_pos: QPointF | None = None
        self._show_p95_line: bool = True
        self._mode_label: str = ""
        self._legend_hit_rects: list[tuple[QRectF, str]] = []
        self.setMouseTracking(True)
        self.setMinimumSize(240, 200)

    def _color_idx_for_host(self, host: str) -> int:
        idx = self._host_color_map.get(host)
        if idx is None:
            idx = self._next_color_idx
            self._host_color_map[host] = idx
            self._next_color_idx += 1
        return idx

    def _color_for_host(self, host: str, colors: list[str]) -> QColor:
        idx = self._color_idx_for_host(host)
        return QColor(colors[idx % len(colors)])

    def _line_style_for_host(self, host: str) -> Qt.PenStyle:
        idx = self._color_idx_for_host(host)
        if idx < 6:
            return Qt.SolidLine
        if idx < 13:
            return Qt.DashLine
        return Qt.DashDotLine

    def set_dark(self, dark: bool):
        self._dark = dark
        self.update()

    def set_show_p95_line(self, enabled: bool):
        self._show_p95_line = bool(enabled)
        self.update()

    def set_mode_label(self, label: str):
        self._mode_label = label
        self.update()

    def set_selected_host(self, host: str | None):
        if host != self._selected_host:
            self._selected_host = host
            self.update()

    def set_data(self, host_data, max_points, total_candidates=None):
        self.max_points = max(1, int(max_points))
        if not host_data:
            self._host_color_map.clear()
            self._next_color_idx = 0
        self.history = {}
        for host, data in host_data.items():
            if data.get("latencies"):
                self.history[host] = list(data["latencies"])[-self.max_points:]
                if len(self.history) >= self.MAX_HOSTS:
                    break
        self.total_candidates = total_candidates if total_candidates is not None else len(host_data)
        self.update()

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            pos = event.position()
            for rect, host in self._legend_hit_rects:
                if rect.contains(pos):
                    self.host_clicked.emit(host)
                    break
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event):
        self._hover_pos = event.position()
        self.update()
        super().mouseMoveEvent(event)

    def leaveEvent(self, event):
        if self._hover_pos is not None:
            self._hover_pos = None
            self.update()
        super().leaveEvent(event)

    @staticmethod
    def _elide(text, max_chars=16):
        text = str(text)
        return text if len(text) <= max_chars else text[: max_chars - 1] + "…"

    def paintEvent(self, _event):
        _event.accept()
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        dark = self._dark
        t = _theme_tokens(dark)
        bg = QColor(t["bg_table"])
        title_color = QColor(t["text_muted"])
        axis_text = QColor(t["text_caption"])
        grid_color = QColor(255, 255, 255, 16) if dark else QColor(15, 23, 42, 18)
        plot_border = QColor(255, 255, 255, 24) if dark else QColor(15, 23, 42, 24)
        legend_color = QColor(t["text_main"])
        legend_bg = QColor(t["header_bg"])
        drop_color = QColor(t["status_err"])
        colors = self.COLORS_DARK if dark else self.COLORS_LIGHT

        self._legend_hit_rects = []
        painter.fillRect(self.rect(), bg)
        painter.setPen(title_color)
        title_font = QFont("Segoe UI", 9, QFont.Bold)
        title_font.setStyleHint(QFont.SansSerif)
        title_font.setLetterSpacing(QFont.AbsoluteSpacing, 0.4)
        painter.setFont(title_font)
        mode_tag = f" • {self._mode_label}" if self._mode_label else ""
        if self.total_candidates > self.MAX_HOSTS and not self._mode_label:
            title_txt = f"LATENCY TELEMETRY TRACE (TOP {self.MAX_HOSTS} OF {self.total_candidates} HOSTS)"
        else:
            title_txt = f"LATENCY TELEMETRY TRACE{mode_tag}"
        painter.drawText(14, 20, title_txt)

        n_hosts = len(self.history)
        legend_w = 192 if n_hosts else 0
        left_axis, top_m, bottom_m, right_gap = 56, 32, 26, 10
        plot = self.rect().adjusted(left_axis, top_m, -(legend_w + right_gap + 6), -bottom_m)
        legend_rect = QRectF(
            self.width() - legend_w - right_gap,
            top_m,
            legend_w,
            max(0, self.height() - top_m - bottom_m),
        )

        if plot.width() < 20 or plot.height() < 20:
            return

        if not self.history:
            painter.setPen(axis_text)
            painter.setFont(QFont("Segoe UI", 10))
            painter.drawText(plot, Qt.AlignCenter, "Waiting for ICMP telemetry samples...")
            return

        valid = [v for vals in self.history.values() for v in vals if v is not None and v >= 0]
        max_latency = max(10.0, (max(valid) if valid else 10.0) * 1.15)

        if valid:
            p95_all = calculate_percentile(valid, 95.0)
            avg_all = sum(valid) / len(valid)
            min_all = min(valid)
            painter.setPen(axis_text)
            painter.setFont(QFont("Consolas", 8))
            painter.drawText(
                QRectF(left_axis, 6, max(100.0, self.width() - left_axis - right_gap), 18),
                Qt.AlignRight | Qt.AlignVCenter,
                f"Min {min_all:.1f}  •  Avg {avg_all:.1f}  •  P95 {p95_all:.1f} ms",
            )

        grid_pen = QPen(grid_color)
        grid_pen.setStyle(Qt.DotLine)
        axis_font = QFont("Consolas", 8)
        axis_font.setStyleHint(QFont.Monospace)
        for i in range(5):
            y = plot.top() + plot.height() * i / 4
            painter.setPen(grid_pen)
            painter.drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y))
            val = max_latency * (4 - i) / 4
            painter.setPen(axis_text)
            painter.setFont(axis_font)
            painter.drawText(
                QRectF(2, y - 9, left_axis - 8, 18),
                Qt.AlignRight | Qt.AlignVCenter,
                f"{val:.0f}ms",
            )

        painter.setPen(QPen(plot_border))
        painter.drawRect(plot)
        painter.save()
        painter.setClipRect(plot)

        x_slots = max(2, max((len(v) for v in self.history.values()), default=2))
        has_selection = bool(self._selected_host and self._selected_host in self.history)

        ordered_items = sorted(
            self.history.items(),
            key=lambda kv: 1 if kv[0] == self._selected_host else 0,
        )

        for host, values in ordered_items:
            if not values:
                continue
            is_selected = host == self._selected_host
            base_color = QColor(self._color_for_host(host, colors))
            if has_selection and not is_selected:
                base_color.setAlpha(88)

            pen = QPen(base_color)
            pen.setWidthF(2.5 if is_selected else 1.8)
            pen.setStyle(Qt.SolidLine if is_selected else self._line_style_for_host(host))
            pen.setCapStyle(Qt.RoundCap)
            pen.setJoinStyle(Qt.RoundJoin)

            n = len(values)
            offset_slot = x_slots - n
            segments: list[list[QPointF]] = []
            current_seg: list[QPointF] = []
            drop_xs: list[float] = []
            last_valid_pt: QPointF | None = None

            for i, value in enumerate(values):
                x = plot.left() if x_slots <= 1 else plot.left() + plot.width() * (offset_slot + i) / (x_slots - 1)
                if value is None:
                    drop_xs.append(x)
                    if current_seg:
                        segments.append(current_seg)
                        current_seg = []
                else:
                    clamped = max(0.0, min(float(value), max_latency))
                    y = plot.bottom() - plot.height() * clamped / max_latency
                    pt = QPointF(x, y)
                    current_seg.append(pt)
                    last_valid_pt = pt
            if current_seg:
                segments.append(current_seg)

            draw_area = is_selected or (n_hosts <= 4 and not has_selection)
            if draw_area:
                for seg in segments:
                    if len(seg) < 2:
                        continue
                    poly_points = [QPointF(seg[0].x(), plot.bottom())] + seg + [QPointF(seg[-1].x(), plot.bottom())]
                    grad = QLinearGradient(0, plot.top(), 0, plot.bottom())
                    fill_top = QColor(base_color)
                    fill_top.setAlpha(36 if is_selected else (24 if dark else 16))
                    grad.setColorAt(0.0, fill_top)
                    fill_bot = QColor(base_color)
                    fill_bot.setAlpha(0)
                    grad.setColorAt(1.0, fill_bot)
                    painter.setPen(Qt.NoPen)
                    painter.setBrush(QBrush(grad))
                    painter.drawPolygon(QPolygonF(poly_points))

            painter.setBrush(Qt.NoBrush)
            for seg in segments:
                if len(seg) >= 2:
                    painter.setPen(pen)
                    for i in range(1, len(seg)):
                        painter.drawLine(seg[i - 1], seg[i])
                elif len(seg) == 1:
                    painter.setPen(Qt.NoPen)
                    painter.setBrush(QBrush(base_color))
                    painter.drawEllipse(seg[0], 2.2, 2.2)
                    painter.setBrush(Qt.NoBrush)

            if drop_xs:
                tick_color = QColor(drop_color)
                if has_selection and not is_selected:
                    tick_color.setAlpha(90)
                drop_pen = QPen(tick_color)
                drop_pen.setWidthF(1.6)
                painter.setPen(drop_pen)
                for dx in drop_xs:
                    painter.drawLine(QPointF(dx, plot.bottom() - 7), QPointF(dx, plot.bottom()))
                    painter.drawLine(QPointF(dx - 2.2, plot.bottom() - 9.5), QPointF(dx + 2.2, plot.bottom() - 5.0))
                    painter.drawLine(QPointF(dx - 2.2, plot.bottom() - 5.0), QPointF(dx + 2.2, plot.bottom() - 9.5))

            last_is_up = values[-1] is not None
            if last_is_up and last_valid_pt is not None:
                painter.setBrush(QBrush(base_color))
                painter.setPen(Qt.NoPen)
                painter.drawEllipse(last_valid_pt, 3.0 if is_selected else 2.5, 3.0 if is_selected else 2.5)
                halo_pen = QPen(base_color)
                halo_pen.setWidthF(1.0)
                painter.setPen(halo_pen)
                painter.setBrush(Qt.NoBrush)
                painter.drawEllipse(last_valid_pt, 5.0 if is_selected else 4.2, 5.0 if is_selected else 4.2)

        if self._show_p95_line and valid:
            p95_source = (
                [v for v in self.history[self._selected_host] if v is not None and v >= 0]
                if has_selection
                else valid
            )
            if p95_source:
                p95_ref = calculate_percentile(p95_source, 95.0)
                clamped_p95 = max(0.0, min(float(p95_ref), max_latency))
                p95_y = plot.bottom() - plot.height() * clamped_p95 / max_latency
                p95_color = QColor(t["status_warn"])
                p95_pen = QPen(p95_color)
                p95_pen.setWidthF(1.2)
                p95_pen.setStyle(Qt.DashLine)
                painter.setPen(p95_pen)
                painter.drawLine(QPointF(plot.left(), p95_y), QPointF(plot.right(), p95_y))
                pill_w, pill_h = 84.0, 16.0
                pill_y = max(plot.top() + 2.0, min(p95_y - pill_h / 2.0, plot.bottom() - pill_h - 2.0))
                pill_rect = QRectF(plot.right() - pill_w - 6.0, pill_y, pill_w, pill_h)
                pill_bg = QColor(t["bg_card"])
                pill_bg.setAlpha(235)
                painter.setPen(QPen(p95_color, 0.9))
                painter.setBrush(QBrush(pill_bg))
                painter.drawRoundedRect(pill_rect, 4.0, 4.0)
                painter.setBrush(Qt.NoBrush)
                painter.setFont(QFont("Consolas", 8, QFont.Bold))
                painter.drawText(pill_rect, Qt.AlignCenter, f"P95 {p95_ref:.1f}ms")

        if self._hover_pos is not None and QRectF(plot).contains(self._hover_pos) and x_slots >= 2:
            rel_x = (self._hover_pos.x() - plot.left()) / max(1.0, plot.width())
            slot_idx = max(0, min(x_slots - 1, round(rel_x * (x_slots - 1))))
            snap_x = plot.left() + plot.width() * slot_idx / (x_slots - 1)
            cross_pen = QPen(QColor(255, 255, 255, 70) if dark else QColor(15, 23, 42, 70), 1.0, Qt.DashLine)
            painter.setPen(cross_pen)
            painter.drawLine(QPointF(snap_x, plot.top()), QPointF(snap_x, plot.bottom()))

            hover_rows: list[tuple[str, QColor, str]] = []
            for host, values in ordered_items[::-1]:
                offset_slot = x_slots - len(values)
                local_idx = slot_idx - offset_slot
                if 0 <= local_idx < len(values):
                    v = values[local_idx]
                    val_txt = f"{v:.1f} ms" if v is not None else "DROP"
                    c = self._color_for_host(host, colors) if v is not None else drop_color
                    hover_rows.append((host, c, val_txt))
                if len(hover_rows) >= 6:
                    break

            if hover_rows:
                box_w = min(196.0, max(120.0, plot.width() - 16.0))
                line_h = 16.0
                box_h = 22.0 + len(hover_rows) * line_h
                bx = snap_x + 10.0 if (snap_x + 10.0 + box_w) <= plot.right() else snap_x - box_w - 10.0
                bx = max(plot.left() + 4.0, min(bx, plot.right() - box_w - 4.0))
                by = plot.top() + 8.0
                tip_rect = QRectF(bx, by, box_w, box_h)
                tip_bg = QColor(t["bg_card"])
                tip_bg.setAlpha(240)
                painter.setPen(QPen(plot_border))
                painter.setBrush(QBrush(tip_bg))
                painter.drawRoundedRect(tip_rect, 6, 6)

                painter.setFont(QFont("Consolas", 8))
                painter.setPen(axis_text)
                painter.drawText(QRectF(bx + 8, by + 4, box_w - 16, 14), Qt.AlignLeft | Qt.AlignVCenter, f"Sample #{slot_idx + 1}")
                for idx_r, (h_name, h_col, h_val) in enumerate(hover_rows):
                    ry = by + 20 + idx_r * line_h
                    painter.setPen(Qt.NoPen)
                    painter.setBrush(QBrush(h_col))
                    painter.drawEllipse(QPointF(bx + 12, ry + 7), 3, 3)
                    painter.setPen(legend_color)
                    painter.drawText(QRectF(bx + 20, ry, box_w - 86, line_h), Qt.AlignLeft | Qt.AlignVCenter, self._elide(h_name, 14))
                    painter.setPen(h_col)
                    painter.drawText(QRectF(bx + box_w - 66, ry, 58, line_h), Qt.AlignRight | Qt.AlignVCenter, h_val)

        painter.restore()

        painter.fillRect(legend_rect, legend_bg)
        painter.setPen(QPen(plot_border))
        painter.drawRoundedRect(legend_rect, 8, 8)

        row_h = 21
        max_rows = max(1, int(legend_rect.height() // row_h) - 1)
        items = list(self.history.items())
        shown = items[:max_rows]
        hidden = len(items) - len(shown)

        legend_font = QFont("Segoe UI", 8)
        val_font = QFont("Consolas", 8)
        val_font.setStyleHint(QFont.Monospace)
        for idx, (host, values) in enumerate(shown):
            ly = legend_rect.top() + 12 + idx * row_h
            hit_rect = QRectF(legend_rect.left() + 2, ly - 10, legend_w - 4, row_h)
            self._legend_hit_rects.append((hit_rect, host))
            color = self._color_for_host(host, colors)
            is_sel = host == self._selected_host
            if is_sel:
                sel_bg = QColor("#1e2e2a") if dark else QColor("#dcfce7")
                painter.setPen(QPen(QColor(t["accent"]), 1.0))
                painter.setBrush(QBrush(sel_bg))
                painter.drawRoundedRect(hit_rect, 4.0, 4.0)
            lx = legend_rect.left() + 8
            painter.setBrush(QBrush(color))
            painter.setPen(Qt.NoPen)
            painter.drawRoundedRect(QRectF(lx, ly - 3, 12, 6), 3, 3)

            latest_val = values[-1] if values else None
            latest_txt = f"{latest_val:.1f}ms" if latest_val is not None else "DROP"

            painter.setFont(legend_font)
            painter.setPen(legend_color if (is_sel or not has_selection) else axis_text)
            painter.drawText(
                QRectF(lx + 17, ly - 8, legend_w - 80, 16),
                Qt.AlignLeft | Qt.AlignVCenter,
                self._elide(host, 15),
            )
            painter.setFont(val_font)
            painter.setPen(color if latest_val is not None else drop_color)
            painter.drawText(
                QRectF(legend_rect.right() - 60, ly - 8, 52, 16),
                Qt.AlignRight | Qt.AlignVCenter,
                latest_txt,
            )

        extra_omitted = max(0, self.total_candidates - len(items))
        total_omitted = hidden + extra_omitted
        if total_omitted > 0:
            ly = legend_rect.top() + 12 + len(shown) * row_h
            painter.setFont(legend_font)
            painter.setPen(axis_text)
            painter.drawText(
                QRectF(legend_rect.left() + 8, ly - 8, legend_w - 16, 16),
                Qt.AlignLeft | Qt.AlignVCenter,
                f"+{total_omitted} more...",
            )

        painter.setPen(axis_text)
        painter.setFont(QFont("Segoe UI", 8))
        painter.drawText(
            QRectF(plot.left(), plot.bottom() + 6, plot.width(), 18),
            Qt.AlignCenter,
            f"Buffer window: last {self.max_points} telemetry probes",
        )


# ---------------------------------------------------------------------------
# Sparkline Delegate & Embedded Host Inspector Panel
# ---------------------------------------------------------------------------
class SparklineDelegate(QStyledItemDelegate):
    """Render compact inline latency sparkline + drop ticks inside table Trend column."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._dark = True

    def set_dark(self, dark: bool):
        self._dark = dark

    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index):
        self.initStyleOption(option, index)
        painter.save()
        if option.widget is not None:
            option.widget.style().drawPrimitive(QStyle.PE_PanelItemViewItem, option, painter, option.widget)
        painter.setRenderHint(QPainter.Antialiasing)

        t = _theme_tokens(self._dark)
        samples = index.data(Qt.UserRole + 1)
        status = index.data(Qt.UserRole + 2) or ""

        rect = option.rect.adjusted(5, 3, -5, -3)
        if rect.width() < 12 or rect.height() < 6:
            painter.restore()
            return

        if not samples:
            painter.setPen(QColor(t["text_caption"]))
            painter.drawText(rect, Qt.AlignCenter, "—")
            painter.restore()
            return

        recent = list(samples)[-30:]
        valid = [float(v) for v in recent if v is not None and v >= 0]

        base_pen = QPen(QColor(255, 255, 255, 18) if self._dark else QColor(15, 23, 42, 20), 1.0)
        painter.setPen(base_pen)
        painter.drawLine(QPointF(rect.left(), rect.bottom()), QPointF(rect.right(), rect.bottom()))

        if is_down_status(status) or (valid and len(valid) < len(recent) * 0.7):
            line_color = QColor(t["status_err"])
        elif valid and (max(valid) >= 150.0 or (sum(valid) / len(valid)) >= 100.0 or len(valid) < len(recent)):
            line_color = QColor(t["status_warn"])
        else:
            line_color = QColor(t["status_ok"])

        n = len(recent)
        min_v = min(valid) if valid else 0.0
        max_v = max(valid) if valid else 1.0
        span = max(1.0, max_v - min_v)

        segments: list[list[QPointF]] = []
        current_seg: list[QPointF] = []
        drop_xs: list[float] = []

        for idx, val in enumerate(recent):
            x = rect.left() if n == 1 else rect.left() + rect.width() * idx / (n - 1)
            if val is None:
                drop_xs.append(x)
                if current_seg:
                    segments.append(current_seg)
                    current_seg = []
            else:
                norm = 0.5 if max_v == min_v else (float(val) - min_v) / span
                y = rect.bottom() - 2.0 - norm * max(2.0, rect.height() - 4.0)
                current_seg.append(QPointF(x, y))
        if current_seg:
            segments.append(current_seg)

        pen = QPen(line_color, 1.4, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin)
        painter.setPen(pen)
        for seg in segments:
            if len(seg) >= 2:
                for i in range(1, len(seg)):
                    painter.drawLine(seg[i - 1], seg[i])
            elif len(seg) == 1:
                painter.setBrush(QBrush(line_color))
                painter.drawEllipse(seg[0], 1.6, 1.6)
                painter.setBrush(Qt.NoBrush)

        if drop_xs:
            drop_pen = QPen(QColor(t["status_err"]), 1.4)
            painter.setPen(drop_pen)
            for dx in drop_xs:
                painter.drawLine(QPointF(dx, rect.bottom() - 5.0), QPointF(dx, rect.bottom()))

        painter.restore()


class HostInspectorPanel(QWidget):
    """Embedded live telemetry inspector for the currently selected host."""

    popout_requested = Signal(str)

    METRIC_KEYS = (
        ("Sent", "sent"),
        ("Received", "received"),
        ("Loss %", "loss"),
        ("Consec Fails", "fails"),
        ("Min RTT", "min"),
        ("Avg RTT", "avg"),
        ("Max RTT", "max"),
        ("Max Streak", "max_streak"),
        ("P95 RTT", "p95"),
        ("P99 RTT", "p99"),
        ("RFC Jitter", "jitter"),
        ("Down Events", "down_events"),
    )

    def __init__(self, dark: bool = True, parent=None):
        super().__init__(parent)
        self._dark = dark
        self._host: str | None = None
        self._data: dict | None = None
        self._last_pill_state = None
        self._val_labels: dict[str, QLabel] = {}
        self._build_ui()
        self.set_dark(dark)

    def _build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(4, 4, 4, 4)
        root.setSpacing(5)

        hdr = QHBoxLayout()
        hdr.setSpacing(6)

        self.host_label = QLabel("Select a host row or legend entry")
        self.host_label.setObjectName("inspectorHostTitle")
        self.host_label.setTextFormat(Qt.PlainText)
        hdr.addWidget(self.host_label, 1)

        self.status_pill = QLabel("—")
        self.status_pill.setTextFormat(Qt.PlainText)
        hdr.addWidget(self.status_pill)

        self.copy_btn = QPushButton("Copy")
        self.copy_btn.setObjectName("miniToolBtn")
        self.copy_btn.setCursor(Qt.PointingHandCursor)
        self.copy_btn.setFixedHeight(22)
        self.copy_btn.setEnabled(False)
        self.copy_btn.clicked.connect(self._copy_stats)
        hdr.addWidget(self.copy_btn)

        self.popout_btn = QPushButton("Pop Out")
        self.popout_btn.setObjectName("miniToolBtn")
        self.popout_btn.setCursor(Qt.PointingHandCursor)
        self.popout_btn.setFixedHeight(22)
        self.popout_btn.setEnabled(False)
        self.popout_btn.clicked.connect(lambda: self._host and self.popout_requested.emit(self._host))
        hdr.addWidget(self.popout_btn)
        root.addLayout(hdr)

        grid_frame = QFrame()
        grid_frame.setObjectName("inspectorGridFrame")
        grid = QGridLayout(grid_frame)
        grid.setContentsMargins(5, 5, 5, 5)
        grid.setSpacing(4)

        for idx, (label_text, key) in enumerate(self.METRIC_KEYS):
            r, c = idx // 4, idx % 4
            cell = QFrame()
            cell.setObjectName("inspectorCell")
            cl = QVBoxLayout(cell)
            cl.setContentsMargins(6, 3, 6, 3)
            cl.setSpacing(1)
            lbl = QLabel(label_text.upper())
            lbl.setObjectName("inspectorCellLabel")
            lbl.setTextFormat(Qt.PlainText)
            val = QLabel("—")
            val.setObjectName("inspectorCellValue")
            val.setTextFormat(Qt.PlainText)
            cl.addWidget(lbl)
            cl.addWidget(val)
            self._val_labels[key] = val
            grid.addWidget(cell, r, c)
        root.addWidget(grid_frame)

        self.meta_label = QLabel("Last Up: —   •   Last Down: —")
        self.meta_label.setObjectName("inspectorMeta")
        self.meta_label.setTextFormat(Qt.PlainText)
        root.addWidget(self.meta_label)

        self.timeline_text = QTextEdit()
        self.timeline_text.setObjectName("inspectorLog")
        self.timeline_text.setReadOnly(True)
        self.timeline_text.setPlaceholderText("Live probe stream for the selected host will appear here...")
        root.addWidget(self.timeline_text, 1)

    def set_dark(self, dark: bool):
        self._dark = dark
        self._last_pill_state = None
        t = _theme_tokens(dark)
        self.setStyleSheet(f"""
            QLabel#inspectorHostTitle {{
                color: {t["text_main"]};
                font-family: "Consolas", monospace;
                font-size: 12px;
                font-weight: 700;
            }}
            QFrame#inspectorGridFrame {{
                background-color: {t["bg_table"]};
                border: 1px solid {t["border_subtle"]};
                border-radius: 7px;
            }}
            QFrame#inspectorCell {{
                background-color: {t["bg_elevated"]};
                border: 1px solid {t["border_subtle"]};
                border-radius: 5px;
            }}
            QLabel#inspectorCellLabel {{
                color: {t["text_caption"]};
                font-size: 9px;
                font-weight: 700;
                letter-spacing: 0.4px;
            }}
            QLabel#inspectorCellValue {{
                color: {t["text_main"]};
                font-family: "Consolas", monospace;
                font-size: 11px;
                font-weight: 700;
            }}
            QLabel#inspectorMeta {{
                color: {t["text_muted"]};
                font-family: "Consolas", monospace;
                font-size: 10px;
            }}
            QTextEdit#inspectorLog {{
                background-color: {t["log_bg"]};
                color: {t["log_fg"]};
                border: 1px solid {t["border_subtle"]};
                border-radius: 6px;
                padding: 5px;
                font-family: "Consolas", monospace;
                font-size: 11px;
            }}
            QPushButton#miniToolBtn {{
                background-color: {t["bg_elevated"]};
                color: {t["text_main"]};
                border: 1px solid {t["border_subtle"]};
                border-radius: 5px;
                font-size: 11px;
                font-weight: 600;
                padding: 2px 9px;
            }}
            QPushButton#miniToolBtn:hover {{
                background-color: {t["bg_hover"]};
                border-color: {t["border_highlight"]};
            }}
            QPushButton#miniToolBtn:disabled {{
                color: {t["disabled_fg"]};
                background-color: {t["disabled_bg"]};
            }}
        """)
        if self._data is not None:
            self.refresh(self._data)
        else:
            self._update_status_pill("Idle")

    def _update_status_pill(self, status: str):
        state = (status, self._dark)
        if state == self._last_pill_state:
            return
        self._last_pill_state = state
        t = _theme_tokens(self._dark)
        if status == "Connected":
            col, bg, bd = t["status_ok"], "rgba(62, 207, 142, 0.14)" if self._dark else "#dcfce7", "rgba(62, 207, 142, 0.40)" if self._dark else "#86efac"
        elif status in ("Queued", "Idle", "—"):
            col, bg, bd = t["text_muted"], "rgba(155, 161, 171, 0.14)" if self._dark else "#f1f5f9", "rgba(155, 161, 171, 0.35)" if self._dark else "#cbd5e1"
        elif status in ("No ICMP Reply", "DNS Error"):
            col, bg, bd = t["status_warn"], "rgba(251, 191, 36, 0.14)" if self._dark else "#fef3c7", "rgba(251, 191, 36, 0.40)" if self._dark else "#f59e0b"
        else:
            col, bg, bd = t["status_err"], "rgba(251, 113, 133, 0.14)" if self._dark else "#ffe4e6", "rgba(251, 113, 133, 0.40)" if self._dark else "#fda4af"
        self.status_pill.setText(status)
        self.status_pill.setStyleSheet(
            f"background: {bg}; color: {col}; border: 1px solid {bd}; border-radius: 5px; "
            "font-weight: 700; font-size: 10px; padding: 2px 8px;"
        )

    def set_host(self, host: str | None, data: dict | None):
        self._host = host
        self._data = data
        if not host or not data:
            self.host_label.setText("Select a host row or legend entry")
            self.copy_btn.setEnabled(False)
            self.popout_btn.setEnabled(False)
            self._update_status_pill("—")
            for lbl in self._val_labels.values():
                lbl.setText("—")
            self.meta_label.setText("Last Up: —   •   Last Down: —")
            self.timeline_text.clear()
            return
        self.host_label.setText(host)
        self.copy_btn.setEnabled(True)
        self.popout_btn.setEnabled(True)
        self.refresh(data)

    def refresh(self, data: dict | None):
        if not data or not self._host:
            return
        self._data = data
        status = data.get("last_status") or "Queued"
        self._update_status_pill(status)

        sent, received, loss_pct, min_lat, max_lat, avg_lat = compute_host_stats(data)
        valid = [float(v) for v in data.get("latencies", []) if v is not None and v >= 0]
        if min_lat is None and valid:
            min_lat = min(valid)
            max_lat = max(valid)
            avg_lat = sum(valid) / len(valid)

        self._val_labels["sent"].setText(str(sent))
        self._val_labels["received"].setText(str(received))
        self._val_labels["loss"].setText(f"{loss_pct:.1f}%" if loss_pct is not None else "n/a")
        self._val_labels["fails"].setText(str(data.get("consecutive_fails", 0)))
        self._val_labels["max_streak"].setText(str(data.get("max_consecutive_fails", data.get("consecutive_fails", 0))))
        self._val_labels["down_events"].setText(str(data.get("down_events", 0)))

        if min_lat is not None and valid:
            p95 = calculate_percentile(valid, 95.0)
            p99 = calculate_percentile(valid, 99.0)
            jit = calculate_rfc3550_jitter(valid)
            self._val_labels["min"].setText(f"{min_lat:.2f} ms")
            self._val_labels["avg"].setText(f"{avg_lat:.2f} ms")
            self._val_labels["max"].setText(f"{max_lat:.2f} ms")
            self._val_labels["p95"].setText(f"{p95:.2f} ms")
            self._val_labels["p99"].setText(f"{p99:.2f} ms")
            self._val_labels["jitter"].setText(f"{jit:.2f} ms")
        else:
            for k in ("min", "avg", "max", "p95", "p99", "jitter"):
                self._val_labels[k].setText("—")

        last_up = data.get("last_up_time", "-")
        last_down = data.get("last_down_time", "-")
        err = data.get("last_error")
        meta = f"Last Up: {last_up}   •   Last Down: {last_down}"
        if err:
            meta += f"   •   Error: {err}"
        self.meta_label.setText(meta)

        logs = data.get("timeline_stats", [])
        new_text = "\n".join(logs[-80:]) if logs else "No timeline logs yet."
        if self.timeline_text.toPlainText() != new_text:
            sb = self.timeline_text.verticalScrollBar()
            at_bottom = sb.value() >= max(0, sb.maximum() - 4)
            self.timeline_text.setPlainText(new_text)
            if at_bottom:
                sb.setValue(sb.maximum())

    def _copy_stats(self):
        if not self._host or not self._data:
            return
        lines = [f"Host: {self._host} ({self._data.get('last_status') or 'Queued'})"]
        for title, key in self.METRIC_KEYS:
            lines.append(f"{title}: {self._val_labels[key].text()}")
        lines.append(self.meta_label.text())
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText("\n".join(lines))


# ---------------------------------------------------------------------------
# Brand Icon & Card-like frame & Metric KPI widgets
# ---------------------------------------------------------------------------
class BrandIconWidget(QWidget):
    """Cybernetic NOC radar vector glyph for fping Linux."""

    def __init__(self, size: int = 34, parent=None):
        super().__init__(parent)
        self.setFixedSize(size, size)
        self._dark = True

    def set_dark(self, dark: bool):
        self._dark = dark
        self.update()

    def paintEvent(self, _event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        w, h = float(self.width()), float(self.height())
        dark = self._dark

        # Rounded squircle background with adaptive theme gradient
        grad = QLinearGradient(0, 0, w, h)
        if dark:
            grad.setColorAt(0.0, QColor("#242938"))
            grad.setColorAt(1.0, QColor("#14171f"))
            border_pen = QPen(QColor(62, 207, 142, 90), 1.2)
            ring_pen1 = QPen(QColor(62, 207, 142, 45), 1)
            ring_pen2 = QPen(QColor(62, 207, 142, 85), 1)
            cross_pen = QPen(QColor(0, 229, 255, 130), 1)
            center_color = QColor("#3ecf8e")
        else:
            grad.setColorAt(0.0, QColor("#f8fafc"))
            grad.setColorAt(1.0, QColor("#e2e8f0"))
            border_pen = QPen(QColor(5, 150, 105, 110), 1.2)
            ring_pen1 = QPen(QColor(5, 150, 105, 45), 1)
            ring_pen2 = QPen(QColor(5, 150, 105, 80), 1)
            cross_pen = QPen(QColor(8, 145, 178, 120), 1)
            center_color = QColor("#059669")

        painter.setBrush(QBrush(grad))
        painter.setPen(border_pen)
        painter.drawRoundedRect(QRectF(1, 1, w - 2, h - 2), 8, 8)

        # Concentric radar rings
        cx, cy = w / 2.0, h / 2.0
        painter.setBrush(Qt.NoBrush)
        painter.setPen(ring_pen1)
        painter.drawEllipse(QPointF(cx, cy), w * 0.35, h * 0.35)
        painter.setPen(ring_pen2)
        painter.drawEllipse(QPointF(cx, cy), w * 0.20, h * 0.20)

        # Cyber crosshair sweep
        painter.setPen(cross_pen)
        painter.drawLine(QPointF(cx, 4), QPointF(cx, h - 4))
        painter.drawLine(QPointF(4, cy), QPointF(w - 4, cy))

        # Glowing center radar target blip
        painter.setBrush(QBrush(center_color))
        painter.setPen(Qt.NoPen)
        painter.drawEllipse(QPointF(cx, cy), 2.5, 2.5)


class CardFrame(QFrame):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("cardFrame")
        self.setFrameShape(QFrame.NoFrame)


class MetricCard(QFrame):
    """Compact high-density NOC KPI stat card with left accent bar."""

    def __init__(self, title: str, value: str = "—", subtitle: str = "", accent_color: str = "#3ecf8e", parent=None):
        super().__init__(parent)
        self.setObjectName("metricCard")
        self.setFrameShape(QFrame.NoFrame)
        self.accent_color = accent_color

        outer = QHBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        self.accent_bar = QFrame()
        self.accent_bar.setFixedWidth(3)
        self.accent_bar.setStyleSheet(
            f"background-color: {accent_color}; border-top-left-radius: 8px; border-bottom-left-radius: 8px;"
        )
        outer.addWidget(self.accent_bar)

        layout = QVBoxLayout()
        layout.setContentsMargins(10, 4, 10, 4)
        layout.setSpacing(1)

        header_row = QHBoxLayout()
        header_row.setContentsMargins(0, 0, 0, 0)
        header_row.setSpacing(5)

        self.indicator_dot = QLabel("●")
        self.indicator_dot.setObjectName("metricDot")
        self.indicator_dot.setTextFormat(Qt.PlainText)
        self.indicator_dot.setStyleSheet(f"color: {accent_color}; font-size: 7px; background: transparent;")
        header_row.addWidget(self.indicator_dot)

        self.lbl_title = QLabel(title.upper())
        self.lbl_title.setObjectName("metricTitle")
        self.lbl_title.setTextFormat(Qt.PlainText)
        header_row.addWidget(self.lbl_title, 1)
        layout.addLayout(header_row)

        self.lbl_val = QLabel(value)
        self.lbl_val.setObjectName("metricValue")
        self.lbl_val.setTextFormat(Qt.PlainText)

        self.lbl_sub = QLabel(subtitle)
        self.lbl_sub.setObjectName("metricSub")
        self.lbl_sub.setTextFormat(Qt.PlainText)

        layout.addWidget(self.lbl_val)
        layout.addWidget(self.lbl_sub)
        outer.addLayout(layout, 1)

    def set_data(self, value: str, subtitle: str | None = None):
        self.lbl_val.setText(str(value))
        if subtitle is not None:
            self.lbl_sub.setText(str(subtitle))


# ---------------------------------------------------------------------------
# Main Application
# ---------------------------------------------------------------------------
class PingMonitorApp(QMainWindow):
    PACKET_SIZE_BYTES = 56
    PING_INTERVAL_SECONDS = 2.0
    SEND_GAP_MS = 10
    GRAPH_HISTORY_POINTS = 60
    TIMEOUT_SECONDS = 2.0
    MAX_LOG_ENTRIES = 1000
    CONFIG_FILE = Path(__file__).resolve().with_name("fping_linux_config.json")

    def __init__(self, config_path: str | Path | None = None):
        super().__init__()
        self._config_file = Path(config_path) if config_path is not None else self.CONFIG_FILE
        self._start_maximized = False
        self.preset_buttons: tuple[QPushButton, ...] = ()
        self.hosts = []
        self.config_warning = None
        self.is_monitoring = False
        self._run_id = 0
        self.probe_task = None
        self._stop_pending = False
        self.probe_pool = QThreadPool(self)
        self.probe_pool.setMaxThreadCount(1)
        self.host_data = {}
        self._host_items = {}
        self._down_host_items = {}
        self.main_splitter = None
        self.vertical_splitter = None
        self.lower_splitter = None
        self._last_down_signature = None
        self._dns_error_count = 0
        self._active_sort_col = None
        self._active_sort_order = Qt.AscendingOrder
        self._compact_rows = True
        self._config_collapsed = False
        self._lower_collapsed = False
        self._status_filter = "all"
        self._chart_mode = "all"
        self._show_p95_line = True
        self._event_filter = "all"
        self._event_log: deque[tuple[str, str, str, str]] = deque(maxlen=500)
        self._events_dirty = False
        self._dirty_hosts: set[str] = set()
        self._host_metrics_cache: dict[str, tuple[float | None, float | None]] = {}
        self._mono_font = QFont("JetBrains Mono", 10)
        self._mono_font.setFamilies(["JetBrains Mono", "Geist Mono", "Consolas", "Courier New"])
        self._mono_font.setStyleHint(QFont.Monospace)
        self._session_start_ts: float | None = None
        self._session_elapsed_secs: float = 0.0
        self._last_total_checks: int = 0
        self._last_rate_ts: float | None = None
        self._probe_rate_pps: float = 0.0

        self.packet_size_bytes = self.PACKET_SIZE_BYTES
        self.ping_interval_seconds = self.PING_INTERVAL_SECONDS
        self.send_gap_ms = self.SEND_GAP_MS
        self.effective_period_ms = round(self.PING_INTERVAL_SECONDS * 1000)
        self.effective_send_gap_ms = self.SEND_GAP_MS
        self.graph_history_points = self.GRAPH_HISTORY_POINTS
        self.timeout_seconds = self.TIMEOUT_SECONDS

        self.setWindowTitle("fping Linux — NOC Telemetry Monitor")
        screen = QApplication.primaryScreen()
        if screen is not None:
            available = screen.availableGeometry()
            width = min(1400, int(available.width() * 0.94))
            height = min(920, int(available.height() * 0.92))
            self.resize(width, height)
            win_h = height
        else:
            self.resize(1280, 800)
            win_h = 800

        self._is_dark = True
        _ensure_system_fonts()

        self.build_ui()
        self.apply_style()
        min_w = max(860, self.minimumSizeHint().width())
        min_h = min(560, win_h)
        self.setMinimumSize(min_w, min_h)

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh_dashboard)
        self.timer.start(1000)

        self.load_config()

    # ------------------------------------------------------------------ UI
    def build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(12, 8, 12, 8)
        root.setSpacing(6)

        # Compact NOC Header Bar
        header = QHBoxLayout()
        header.setContentsMargins(2, 0, 2, 0)
        header.setSpacing(10)

        self.brand_icon = BrandIconWidget(30)
        header.addWidget(self.brand_icon, 0, Qt.AlignVCenter)

        title_row = QHBoxLayout()
        title_row.setContentsMargins(0, 0, 0, 0)
        title_row.setSpacing(7)
        self.title_label = QLabel("FPING LINUX")
        self.title_label.setObjectName("appTitle")
        self.title_label.setTextFormat(Qt.PlainText)
        title_row.addWidget(self.title_label)

        noc_badge = QLabel("KERNEL NOC")
        noc_badge.setObjectName("nocBadge")
        noc_badge.setTextFormat(Qt.PlainText)
        title_row.addWidget(noc_badge)

        linux_badge = QLabel("LINUX-NATIVE")
        linux_badge.setObjectName("linuxBadge")
        linux_badge.setTextFormat(Qt.PlainText)
        title_row.addWidget(linux_badge)

        self.subtitle_label = QLabel("Native fping & async ICMP high-density telemetry console")
        self.subtitle_label.setObjectName("appSubtitle")
        self.subtitle_label.setTextFormat(Qt.PlainText)
        title_row.addWidget(self.subtitle_label)
        title_row.addStretch()
        header.addLayout(title_row, 1)

        right_box = QHBoxLayout()
        right_box.setSpacing(6)
        right_box.setAlignment(Qt.AlignRight | Qt.AlignVCenter)

        self.toggle_config_btn = QPushButton("Config ▴")
        self.toggle_config_btn.setObjectName("headerChipBtn")
        self.toggle_config_btn.setCursor(Qt.PointingHandCursor)
        self.toggle_config_btn.setFixedHeight(26)
        self.toggle_config_btn.setToolTip("Collapse/expand target & fping configuration bar to view more hosts")
        self.toggle_config_btn.clicked.connect(self.toggle_config_panel)

        self.toggle_lower_btn = QPushButton("Panels ▴")
        self.toggle_lower_btn.setObjectName("headerChipBtn")
        self.toggle_lower_btn.setCursor(Qt.PointingHandCursor)
        self.toggle_lower_btn.setFixedHeight(26)
        self.toggle_lower_btn.setToolTip("Collapse/expand lower chart & diagnostic panels to maximize visible host rows")
        self.toggle_lower_btn.clicked.connect(self.toggle_lower_panel)

        self.density_btn = QPushButton("Compact")
        self.density_btn.setObjectName("headerChipBtn")
        self.density_btn.setCursor(Qt.PointingHandCursor)
        self.density_btn.setFixedHeight(26)
        self.density_btn.setToolTip("Toggle table row density (Compact 22px / Comfort 30px)")
        self.density_btn.clicked.connect(self.toggle_density)

        self.theme_btn = QPushButton()
        self.theme_btn.setFixedSize(32, 26)
        self.theme_btn.setCursor(Qt.PointingHandCursor)
        self.theme_btn.clicked.connect(self.toggle_theme)
        self.theme_btn.setObjectName("themeToggleBtn")

        self.status_pill = QLabel("● IDLE")
        self.status_pill.setObjectName("statusIdle")
        self.status_pill.setTextFormat(Qt.PlainText)
        self.status_pill.setFixedHeight(26)
        self.status_pill.setAlignment(Qt.AlignCenter)
        self.status_pill.setMinimumWidth(118)

        right_box.addWidget(self.toggle_config_btn)
        right_box.addWidget(self.toggle_lower_btn)
        right_box.addWidget(self.density_btn)
        right_box.addWidget(self.theme_btn)
        right_box.addWidget(self.status_pill)
        header.addLayout(right_box)
        root.addLayout(header)

        # 6-Card Slim KPI Ribbon
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(6)
        self.card_fleet = MetricCard("Targets", "0 Targets", "Awaiting start", accent_color="#3ecf8e")
        self.card_reachability = MetricCard("Reachability", "100%", "0 up · 0 degraded", accent_color="#00e5ff")
        self.card_latency = MetricCard("Average RTT", "—", "Min / Max —", accent_color="#38bdf8")
        self.card_p95_jitter = MetricCard("P95 / Jitter", "—", "Avg jitter — ms", accent_color="#fbbf24")
        self.card_loss = MetricCard("ICMP Loss", "0.0%", "0 dropped / 0 sent", accent_color="#fb7185")
        self.card_session = MetricCard("Session & Rate", "00:00:00", "0.0 probes/s", accent_color="#a78bfa")
        for card in (
            self.card_fleet,
            self.card_reachability,
            self.card_latency,
            self.card_p95_jitter,
            self.card_loss,
            self.card_session,
        ):
            kpi_row.addWidget(card, 1)
        root.addLayout(kpi_row)

        # Collapsible Full-Width 2-Row Command Bar
        self.config_card = CardFrame()
        config_layout = QVBoxLayout(self.config_card)
        config_layout.setContentsMargins(10, 6, 10, 6)
        config_layout.setSpacing(5)

        # Row 1: Target Fleet Input + Presets + Import/Save + Start/Stop
        row1 = QHBoxLayout()
        row1.setSpacing(6)

        target_lbl = QLabel("TARGETS:")
        target_lbl.setObjectName("sectionCaption")
        target_lbl.setTextFormat(Qt.PlainText)
        row1.addWidget(target_lbl)

        self.host_entry = QLineEdit()
        self.host_entry.setText("8.8.8.8, 1.1.1.1, google.com")
        self.host_entry.setPlaceholderText("IPs, domains, or CIDRs separated by commas (e.g. 8.8.8.8, 10.0.0.0/24)")
        self.host_entry.setClearButtonEnabled(True)
        self.host_entry.setFixedHeight(28)
        row1.addWidget(self.host_entry, 1)

        preset_dns = QPushButton("Public DNS")
        preset_dns.setObjectName("presetChip")
        preset_dns.setCursor(Qt.PointingHandCursor)
        preset_dns.setFixedHeight(28)
        preset_dns.setToolTip("Inject standard public DNS resolvers: 1.1.1.1, 8.8.8.8, 9.9.9.9, 208.67.222.222")
        preset_dns.clicked.connect(lambda: self._inject_preset("1.1.1.1, 8.8.8.8, 9.9.9.9, 208.67.222.222"))

        preset_cloud = QPushButton("Cloud Edge")
        preset_cloud.setObjectName("presetChip")
        preset_cloud.setCursor(Qt.PointingHandCursor)
        preset_cloud.setFixedHeight(28)
        preset_cloud.setToolTip("Inject global cloud targets: cloudflare.com, google.com, github.com, aws.amazon.com")
        preset_cloud.clicked.connect(lambda: self._inject_preset("cloudflare.com, google.com, github.com, aws.amazon.com"))

        preset_lan = QPushButton("Local LAN")
        preset_lan.setObjectName("presetChip")
        preset_lan.setCursor(Qt.PointingHandCursor)
        preset_lan.setFixedHeight(28)
        preset_lan.setToolTip("Inject local network gateways: 192.168.1.1, 192.168.0.1, 10.0.0.1, 127.0.0.1")
        preset_lan.clicked.connect(lambda: self._inject_preset("192.168.1.1, 192.168.0.1, 10.0.0.1, 127.0.0.1"))

        self.preset_buttons = (preset_dns, preset_cloud, preset_lan)
        for pbtn in self.preset_buttons:
            row1.addWidget(pbtn)

        self.import_btn = QPushButton("Import List")
        self.import_btn.clicked.connect(self.import_hosts_from_file)
        self.import_btn.setObjectName("secondaryBtn")
        self.import_btn.setCursor(Qt.PointingHandCursor)
        self.import_btn.setFixedHeight(28)
        row1.addWidget(self.import_btn)

        self.save_config_btn = QPushButton("Save Config")
        self.save_config_btn.clicked.connect(self.save_config)
        self.save_config_btn.setObjectName("secondaryBtn")
        self.save_config_btn.setCursor(Qt.PointingHandCursor)
        self.save_config_btn.setFixedHeight(28)
        row1.addWidget(self.save_config_btn)

        self.start_btn = QPushButton("▶ Start fping")
        self.start_btn.setObjectName("primaryBtn")
        self.start_btn.setCursor(Qt.PointingHandCursor)
        self.start_btn.setFixedHeight(28)
        self.start_btn.setMinimumWidth(128)
        self.start_btn.clicked.connect(self.toggle_monitoring)
        row1.addWidget(self.start_btn)
        config_layout.addLayout(row1)

        # Row 2: fping Timing & Buffer Parameters + Clear / Export Dropdown
        row2 = QHBoxLayout()
        row2.setSpacing(6)

        def _add_param(lbl_text: str, widget: QWidget):
            box = QHBoxLayout()
            box.setSpacing(4)
            lbl = QLabel(lbl_text)
            lbl.setObjectName("paramLabel")
            lbl.setTextFormat(Qt.PlainText)
            box.addWidget(lbl)
            box.addWidget(widget)
            row2.addLayout(box)

        self.send_gap_spin = QSpinBox()
        self.send_gap_spin.setRange(1, 1000)
        self.send_gap_spin.setValue(self.SEND_GAP_MS)
        self.send_gap_spin.setSuffix(" ms")
        self.send_gap_spin.setMinimumWidth(72)
        self.send_gap_spin.setFixedHeight(24)
        self.send_gap_spin.setToolTip("Requested spacing between outbound packets (-i).")
        _add_param("Gap:", self.send_gap_spin)

        self.packet_spin = QSpinBox()
        self.packet_spin.setRange(12, 65500)
        self.packet_spin.setValue(56)
        self.packet_spin.setSuffix(" B")
        self.packet_spin.setMinimumWidth(74)
        self.packet_spin.setFixedHeight(24)
        self.packet_spin.setToolTip("ICMP payload size (min 12 bytes).")
        _add_param("Size:", self.packet_spin)

        self.interval_spin = QDoubleSpinBox()
        self.interval_spin.setRange(0.1, 3600.0)
        self.interval_spin.setDecimals(1)
        self.interval_spin.setSingleStep(0.1)
        self.interval_spin.setValue(self.PING_INTERVAL_SECONDS)
        self.interval_spin.setSuffix(" s")
        self.interval_spin.setMinimumWidth(72)
        self.interval_spin.setFixedHeight(24)
        self.interval_spin.setToolTip("Repeat cycle interval per host (-p).")
        _add_param("Period:", self.interval_spin)

        self.timeout_spin = QDoubleSpinBox()
        self.timeout_spin.setRange(0.1, 10.0)
        self.timeout_spin.setDecimals(1)
        self.timeout_spin.setSingleStep(0.1)
        self.timeout_spin.setValue(2.0)
        self.timeout_spin.setSuffix(" s")
        self.timeout_spin.setMinimumWidth(72)
        self.timeout_spin.setFixedHeight(24)
        self.timeout_spin.setToolTip("Maximum wait time for each echo reply (-t).")
        _add_param("Timeout:", self.timeout_spin)

        self.interval_spin.setMinimum(0.1)
        self.timeout_spin.valueChanged.connect(self._sync_host_period_minimum)

        self.history_spin = QSpinBox()
        self.history_spin.setRange(1, 10000)
        self.history_spin.setValue(60)
        self.history_spin.setSuffix(" pts")
        self.history_spin.setMinimumWidth(78)
        self.history_spin.setFixedHeight(24)
        self.history_spin.setToolTip("Graph telemetry sample window points.")
        _add_param("Window:", self.history_spin)

        row2.addStretch()

        self.clear_btn = QPushButton("Clear")
        self.clear_btn.clicked.connect(self.clear_history)
        self.clear_btn.setEnabled(False)
        self.clear_btn.setObjectName("secondaryBtn")
        self.clear_btn.setCursor(Qt.PointingHandCursor)
        self.clear_btn.setFixedHeight(24)
        row2.addWidget(self.clear_btn)

        self.export_btn = QPushButton("Export")
        self.export_btn.setObjectName("exportBtn")
        self.export_btn.setCursor(Qt.PointingHandCursor)
        self.export_btn.setFixedHeight(24)
        self.export_btn.setToolTip("Export telemetry report (CSV, Excel XLSX, or Summary TXT)")
        self.export_menu = QMenu(self)
        self.export_csv_action = self.export_menu.addAction("Export CSV (.csv)")
        self.export_csv_action.triggered.connect(self.export_report_csv)
        self.export_xlsx_action = self.export_menu.addAction("Export Excel (.xlsx)")
        self.export_xlsx_action.triggered.connect(self.export_report_xlsx)
        self.export_txt_action = self.export_menu.addAction("Export Summary (.txt)")
        self.export_txt_action.triggered.connect(self.export_report_summary)
        self.export_btn.setMenu(self.export_menu)
        # Preserve QAction attributes for existing tests/callers
        self.export_csv_btn = self.export_csv_action
        self.export_xlsx_btn = self.export_xlsx_action
        self.export_txt_btn = self.export_txt_action
        self._set_export_enabled(False)
        row2.addWidget(self.export_btn)

        config_layout.addLayout(row2)
        root.addWidget(self.config_card)

        # Main Vertical Splitter: Large Host Matrix (Top) + Chart & Diagnostic Tabs (Bottom)
        self.vertical_splitter = QSplitter(Qt.Vertical)
        self.vertical_splitter.setObjectName("verticalSplitter")
        root.addWidget(self.vertical_splitter, 1)

        # Upper Deck: Full-Width 13-Column Telemetry Matrix
        dash_card = CardFrame()
        dash_layout = QVBoxLayout(dash_card)
        dash_layout.setContentsMargins(10, 6, 10, 6)
        dash_layout.setSpacing(5)

        top = QHBoxLayout()
        top.setContentsMargins(0, 0, 0, 0)
        top.setSpacing(6)

        dash_title = QLabel("TELEMETRY MATRIX")
        dash_title.setObjectName("strongLabel")
        dash_title.setTextFormat(Qt.PlainText)
        top.addWidget(dash_title)

        self._filter_group = QButtonGroup(self)
        self._filter_group.setExclusive(True)
        self.filter_all_btn = QPushButton("All (0)")
        self.filter_online_btn = QPushButton("Online (0)")
        self.filter_degraded_btn = QPushButton("Degraded (0)")
        self.filter_down_btn = QPushButton("Down (0)")
        for mode_key, btn in (
            ("all", self.filter_all_btn),
            ("online", self.filter_online_btn),
            ("degraded", self.filter_degraded_btn),
            ("down", self.filter_down_btn),
        ):
            btn.setObjectName("filterChipBtn")
            btn.setCheckable(True)
            btn.setCursor(Qt.PointingHandCursor)
            btn.setFixedHeight(24)
            btn.clicked.connect(lambda checked=False, m=mode_key: self._set_status_filter(m))
            self._filter_group.addButton(btn)
            top.addWidget(btn)
        self.filter_all_btn.setChecked(True)

        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText("Filter host or status...")
        self.search_box.setClearButtonEnabled(True)
        self.search_box.textChanged.connect(self.filter_table)
        self.search_box.setMinimumWidth(150)
        self.search_box.setMaximumWidth(210)
        self.search_box.setFixedHeight(24)
        self.search_box.setObjectName("searchBox")
        top.addWidget(self.search_box)

        self.dns_issues_btn = QPushButton("0 DNS Issues")
        self.dns_issues_btn.setObjectName("dnsIssuesBtn")
        self.dns_issues_btn.setCursor(Qt.PointingHandCursor)
        self.dns_issues_btn.setFixedHeight(24)
        self.dns_issues_btn.setToolTip("View hostnames with DNS resolution failures (isolated from telemetry)")
        self.dns_issues_btn.clicked.connect(self.open_dns_issues_dialog)
        top.addWidget(self.dns_issues_btn)

        top.addStretch()

        self.host_count_label = QLabel("0 up / 0 total")
        self.host_count_label.setObjectName("captionLabel")
        self.host_count_label.setTextFormat(Qt.PlainText)
        top.addWidget(self.host_count_label)
        dash_layout.addLayout(top)

        self.table = QTableWidget()
        self.table.setObjectName("liveTelemetryTable")
        self.table.setColumnCount(13)
        self.table.setHorizontalHeaderLabels([
            "Host / IP", "Status", "Sent/Recv", "Latency", "Loss %",
            "Fails", "Min", "Avg", "Max", "P95", "Jitter", "Trend", "Last Down",
        ])
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setMinimumSectionSize(20)
        self.table.verticalHeader().setDefaultSectionSize(22)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setAlternatingRowColors(True)
        self.table.setSortingEnabled(False)
        self.table.setShowGrid(True)
        self.table.setToolTip("Click row for live Inspector focus • Double-click to pop out details • Ctrl+C or right-click to copy")
        self.table.viewport().setCursor(Qt.PointingHandCursor)
        self.table.doubleClicked.connect(self.on_table_double_click)
        self.table.itemSelectionChanged.connect(lambda: self._on_table_selection_changed(self.table))
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._show_table_context_menu)
        self.table.setHorizontalScrollMode(QAbstractItemView.ScrollPerPixel)
        self._sparkline_delegate = SparklineDelegate(self.table)
        self.table.setItemDelegateForColumn(11, self._sparkline_delegate)

        h = self.table.horizontalHeader()
        h.setFixedHeight(28)
        h.setSectionsClickable(True)
        h.setSortIndicatorShown(False)
        h.sectionClicked.connect(self.on_table_header_clicked)
        h.setSectionResizeMode(QHeaderView.Interactive)
        h.setStretchLastSection(True)
        col_widths = (172, 118, 76, 86, 66, 52, 82, 82, 84, 84, 78, 98, 130)
        right_cols = {2, 3, 4, 5, 6, 7, 8, 9, 10, 12}
        for col_idx, width in enumerate(col_widths):
            self.table.setColumnWidth(col_idx, width)
            hdr_item = self.table.horizontalHeaderItem(col_idx)
            if hdr_item is not None:
                align = Qt.AlignCenter if col_idx == 11 else (Qt.AlignRight if col_idx in right_cols else Qt.AlignLeft)
                hdr_item.setTextAlignment(align | Qt.AlignVCenter)
        dash_layout.addWidget(self.table)
        self.vertical_splitter.addWidget(dash_card)

        # Lower Deck: Chart + 3-Tab Diagnostic Workspace
        self.lower_splitter = QSplitter(Qt.Horizontal)
        self.lower_splitter.setObjectName("lowerSplitter")

        chart_card = CardFrame()
        chart_layout = QVBoxLayout(chart_card)
        chart_layout.setContentsMargins(8, 6, 8, 6)
        chart_layout.setSpacing(4)

        chart_bar = QHBoxLayout()
        chart_bar.setContentsMargins(2, 0, 2, 0)
        chart_bar.setSpacing(6)
        chart_lbl = QLabel("TRACE MODE:")
        chart_lbl.setObjectName("sectionCaption")
        chart_lbl.setTextFormat(Qt.PlainText)
        chart_bar.addWidget(chart_lbl)

        self._chart_mode_group = QButtonGroup(self)
        self._chart_mode_group.setExclusive(True)
        self.chart_all_btn = QPushButton("All (20)")
        self.chart_worst_btn = QPushButton("Worst 10")
        self.chart_sel_btn = QPushButton("Selected")
        for mode_key, btn in (
            ("all", self.chart_all_btn),
            ("worst", self.chart_worst_btn),
            ("selected", self.chart_sel_btn),
        ):
            btn.setObjectName("filterChipBtn")
            btn.setCheckable(True)
            btn.setCursor(Qt.PointingHandCursor)
            btn.setFixedHeight(22)
            btn.clicked.connect(lambda checked=False, m=mode_key: self._set_chart_mode(m))
            self._chart_mode_group.addButton(btn)
            chart_bar.addWidget(btn)
        self.chart_all_btn.setChecked(True)
        chart_bar.addStretch()

        self.p95_toggle_btn = QPushButton("P95 Line")
        self.p95_toggle_btn.setObjectName("filterChipBtn")
        self.p95_toggle_btn.setCheckable(True)
        self.p95_toggle_btn.setChecked(True)
        self.p95_toggle_btn.setCursor(Qt.PointingHandCursor)
        self.p95_toggle_btn.setFixedHeight(22)
        self.p95_toggle_btn.clicked.connect(self._toggle_p95_line)
        chart_bar.addWidget(self.p95_toggle_btn)
        chart_layout.addLayout(chart_bar)

        self.chart = LatencyChart()
        self.chart.host_clicked.connect(self._on_chart_host_clicked)
        chart_layout.addWidget(self.chart, 1)
        self.lower_splitter.addWidget(chart_card)

        right_card = CardFrame()
        right_layout = QVBoxLayout(right_card)
        right_layout.setContentsMargins(6, 6, 6, 6)
        right_layout.setSpacing(4)

        self.right_tabs = QTabWidget()
        self.right_tabs.setObjectName("nocTabs")

        # Tab 0: No Reply / Incident Monitor
        down_tab = QWidget()
        down_layout = QVBoxLayout(down_tab)
        down_layout.setContentsMargins(4, 5, 4, 4)
        down_layout.setSpacing(5)
        self.down_summary_label = QLabel("No targets monitored")
        self.down_summary_label.setObjectName("healthyLabel")
        self.down_summary_label.setTextFormat(Qt.PlainText)
        down_layout.addWidget(self.down_summary_label)

        self.down_table = QTableWidget()
        self.down_table.setObjectName("noReplyTable")
        self.down_table.setColumnCount(6)
        self.down_table.setHorizontalHeaderLabels(
            ["Host", "Status", "Fails", "Loss", "Last Failed", "Detail"]
        )
        self.down_table.verticalHeader().setVisible(False)
        self.down_table.verticalHeader().setMinimumSectionSize(20)
        self.down_table.verticalHeader().setDefaultSectionSize(24)
        self.down_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.down_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.down_table.setAlternatingRowColors(True)
        self.down_table.setHorizontalScrollMode(QAbstractItemView.ScrollPerPixel)
        self.down_table.setSortingEnabled(True)
        self.down_table.setToolTip("Double-click any host to open detailed telemetry inspection (or Ctrl+C / right-click to copy)")
        self.down_table.viewport().setCursor(Qt.PointingHandCursor)
        self.down_table.itemSelectionChanged.connect(lambda: self._on_table_selection_changed(self.down_table))
        self.down_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.down_table.customContextMenuRequested.connect(self._show_down_table_context_menu)
        dh = self.down_table.horizontalHeader()
        dh.setFixedHeight(28)
        dh.setSortIndicatorShown(True)
        dh.setSortIndicator(0, Qt.AscendingOrder)
        dh.setSectionResizeMode(QHeaderView.Interactive)
        dh.setStretchLastSection(True)
        for col_idx, width in enumerate((116, 106, 48, 72, 154, 110)):
            self.down_table.setColumnWidth(col_idx, width)
            hdr_item = self.down_table.horizontalHeaderItem(col_idx)
            if hdr_item is not None:
                hdr_item.setTextAlignment((Qt.AlignRight if col_idx in (2, 3) else Qt.AlignLeft) | Qt.AlignVCenter)
        self.down_table.setShowGrid(True)
        self.down_table.doubleClicked.connect(self.on_down_table_double_click)
        down_layout.addWidget(self.down_table)
        self.right_tabs.addTab(down_tab, "No Reply (0)")

        # Tab 1: Embedded Host Inspector
        self.inspector_panel = HostInspectorPanel(dark=self._is_dark, parent=self)
        self.inspector_panel.popout_requested.connect(self._open_host_detail_dialog)
        self.right_tabs.addTab(self.inspector_panel, "Inspector")

        # Tab 2: Live Event Stream
        events_tab = QWidget()
        events_layout = QVBoxLayout(events_tab)
        events_layout.setContentsMargins(4, 5, 4, 4)
        events_layout.setSpacing(5)

        ev_bar = QHBoxLayout()
        ev_bar.setSpacing(4)
        self._ev_filter_group = QButtonGroup(self)
        self._ev_filter_group.setExclusive(True)
        self.ev_all_btn = QPushButton("All")
        self.ev_err_btn = QPushButton("Errors")
        self.ev_warn_btn = QPushButton("Warn")
        self.ev_ok_btn = QPushButton("OK")
        for key, btn in (
            ("all", self.ev_all_btn),
            ("ERR", self.ev_err_btn),
            ("WARN", self.ev_warn_btn),
            ("OK", self.ev_ok_btn),
        ):
            btn.setObjectName("filterChipBtn")
            btn.setCheckable(True)
            btn.setCursor(Qt.PointingHandCursor)
            btn.setFixedHeight(22)
            btn.clicked.connect(lambda checked=False, k=key: self._set_event_filter(k))
            self._ev_filter_group.addButton(btn)
            ev_bar.addWidget(btn)
        self.ev_all_btn.setChecked(True)
        ev_bar.addStretch()

        self.ev_clear_btn = QPushButton("Clear")
        self.ev_clear_btn.setObjectName("miniToolBtn")
        self.ev_clear_btn.setCursor(Qt.PointingHandCursor)
        self.ev_clear_btn.setFixedHeight(22)
        self.ev_clear_btn.clicked.connect(self._clear_events)
        ev_bar.addWidget(self.ev_clear_btn)
        events_layout.addLayout(ev_bar)

        self.events_table = QTableWidget()
        self.events_table.setObjectName("eventsTable")
        self.events_table.setColumnCount(4)
        self.events_table.setHorizontalHeaderLabels(["Time", "Lvl", "Host", "Event"])
        self.events_table.verticalHeader().setVisible(False)
        self.events_table.verticalHeader().setMinimumSectionSize(20)
        self.events_table.verticalHeader().setDefaultSectionSize(22)
        self.events_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.events_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.events_table.setAlternatingRowColors(True)
        self.events_table.setShowGrid(True)
        eh = self.events_table.horizontalHeader()
        eh.setFixedHeight(26)
        eh.setSectionResizeMode(QHeaderView.Interactive)
        eh.setStretchLastSection(True)
        for c_idx, c_w in enumerate((80, 52, 145, 180)):
            self.events_table.setColumnWidth(c_idx, c_w)
        events_layout.addWidget(self.events_table)
        self.right_tabs.addTab(events_tab, "Events (0)")

        right_layout.addWidget(self.right_tabs)
        self.lower_splitter.addWidget(right_card)

        self.lower_splitter.setStretchFactor(0, 58)
        self.lower_splitter.setStretchFactor(1, 42)
        self.lower_splitter.setSizes([740, 520])
        self.lower_splitter.setChildrenCollapsible(False)
        self.vertical_splitter.addWidget(self.lower_splitter)
        self.vertical_splitter.setStretchFactor(0, 6)
        self.vertical_splitter.setStretchFactor(1, 3)

        self.footer_label = QLabel("ICMP Echo Engine • Ready")
        self.footer_label.setAlignment(Qt.AlignCenter)
        self.footer_label.setObjectName("appFooter")
        self.footer_label.setTextFormat(Qt.PlainText)
        root.addWidget(self.footer_label)

    def _inject_preset(self, text: str):
        """Helper to quickly inject preset target host groups."""
        if self.is_monitoring or self._stop_pending:
            return
        self.host_entry.setText(text)

    def _set_export_enabled(self, enabled: bool):
        if hasattr(self, "export_btn"):
            self.export_btn.setEnabled(enabled)
        for act_name in ("export_csv_action", "export_xlsx_action", "export_txt_action"):
            act = getattr(self, act_name, None)
            if act is not None:
                act.setEnabled(enabled)

    def toggle_config_panel(self):
        self._config_collapsed = not self._config_collapsed
        self.config_card.setVisible(not self._config_collapsed)
        self.toggle_config_btn.setText("Config ▾" if self._config_collapsed else "Config ▴")

    def toggle_lower_panel(self):
        self._lower_collapsed = not self._lower_collapsed
        self.lower_splitter.setVisible(not self._lower_collapsed)
        self.toggle_lower_btn.setText("Panels ▾" if self._lower_collapsed else "Panels ▴")

    def toggle_density(self):
        self._compact_rows = not self._compact_rows
        row_h = 22 if self._compact_rows else 30
        self.table.verticalHeader().setDefaultSectionSize(row_h)
        for r in range(self.table.rowCount()):
            self.table.setRowHeight(r, row_h)
        self.density_btn.setText("Compact" if self._compact_rows else "Comfort")

    def _set_status_filter(self, mode: str):
        self._status_filter = mode
        self.filter_table(self.search_box.text())

    def _set_chart_mode(self, mode: str):
        self._chart_mode = mode
        labels = {"all": "", "worst": "WORST 10", "selected": "SELECTED HOST"}
        self.chart.set_mode_label(labels.get(mode, ""))
        self.refresh_dashboard()

    def _toggle_p95_line(self):
        self._show_p95_line = self.p95_toggle_btn.isChecked()
        self.chart.set_show_p95_line(self._show_p95_line)

    def _on_chart_host_clicked(self, host: str):
        self.chart.set_selected_host(host)
        data = self.host_data.get(host)
        if data:
            self.inspector_panel.set_host(host, data)
        item = self._host_items.get(host)
        if item is not None and item.row() >= 0 and not self.table.isRowHidden(item.row()):
            self.table.blockSignals(True)
            self.table.selectRow(item.row())
            self.table.blockSignals(False)

    def _open_host_detail_dialog(self, host: str):
        data = self.host_data.get(host)
        if data:
            dlg = HostDetailDialog(host, data, dark=self._is_dark, parent=self)
            dlg.exec()

    def _set_event_filter(self, level_filter: str):
        self._event_filter = level_filter
        self._rebuild_events_table()
        self._events_dirty = False

    def _clear_events(self):
        self._event_log.clear()
        self._rebuild_events_table()
        self._events_dirty = False

    def _record_event(self, level: str, host: str, message: str, ts: str | None = None):
        short_ts = (ts or time.strftime("%H:%M:%S"))[-8:]
        self._event_log.appendleft((short_ts, level, host, message))
        self._events_dirty = True

    def _rebuild_events_table(self):
        self.events_table.setUpdatesEnabled(False)
        try:
            self.events_table.setRowCount(0)
            t = _theme_tokens(self._is_dark)
            mono = QFont("Consolas", 9)
            for short_ts, level, host, message in list(self._event_log):
                if self._event_filter != "all" and level != self._event_filter:
                    continue
                row = self.events_table.rowCount()
                if row >= 300:
                    break
                self.events_table.insertRow(row)
                lvl_color = QColor(
                    t["status_err"] if level == "ERR" else (
                        t["status_warn"] if level == "WARN" else (
                            t["status_ok"] if level == "OK" else t["status_info"]
                        )
                    )
                )
                for col, txt in enumerate((short_ts, level, host, message)):
                    it = QTableWidgetItem(txt)
                    it.setFont(mono)
                    it.setForeground(lvl_color if col == 1 else QColor(t["text_main"]))
                    if col == 3:
                        it.setToolTip(txt)
                    self.events_table.setItem(row, col, it)
        finally:
            self.events_table.setUpdatesEnabled(True)
        self.right_tabs.setTabText(2, f"Events ({len(self._event_log)})")

    def _on_table_selection_changed(self, table: QTableWidget):
        if not hasattr(self, "chart"):
            return
        other = self.down_table if table is self.table else self.table
        selected = table.selectionModel().selectedRows()
        if selected:
            other.blockSignals(True)
            other.clearSelection()
            other.blockSignals(False)
            row = selected[0].row()
            item = table.item(row, 0)
            host = item.text() if item else None
            self.chart.set_selected_host(host)
            if hasattr(self, "inspector_panel"):
                self.inspector_panel.set_host(host, self.host_data.get(host) if host else None)
            if self._chart_mode == "selected":
                self.refresh_dashboard()
            return
        other_selected = other.selectionModel().selectedRows()
        if other_selected:
            other_item = other.item(other_selected[0].row(), 0)
            host = other_item.text() if other_item else None
            self.chart.set_selected_host(host)
            if hasattr(self, "inspector_panel"):
                self.inspector_panel.set_host(host, self.host_data.get(host) if host else None)
        else:
            self.chart.set_selected_host(None)
            if hasattr(self, "inspector_panel"):
                self.inspector_panel.set_host(None, None)

    # ------------------------------------------------------------------ Theme
    def toggle_theme(self):
        self._is_dark = not self._is_dark
        self.apply_style()
        self.chart.set_dark(self._is_dark)
        if hasattr(self, "brand_icon"):
            self.brand_icon.set_dark(self._is_dark)
        self.chart.update()
        self.refresh_dashboard()

    def apply_style(self):
        dark = self._is_dark
        t = _theme_tokens(dark)
        bg_main = t["bg_main"]
        bg_card = t["bg_card"]
        bg_elevated = t["bg_elevated"]
        bg_input = t["bg_input"]
        border_subtle = t["border_subtle"]
        border_highlight = t["border_highlight"]
        border_focus = t["border_focus"]
        text_main = t["text_main"]
        text_muted = t["text_muted"]
        text_caption = t["text_caption"]
        bg_table = t["bg_table"]
        grid_color = t["grid"]
        header_bg = t["header_bg"]
        header_text = t["text_muted"]
        scroll_bg = "transparent"
        scroll_handle = t["scroll_handle"]
        scroll_hover = t["scroll_hover"]

        # Action-aware deliberate accent button (Supabase Emerald or Incident Rose)
        if self.is_monitoring:
            primary = "#f43f5e" if dark else "#e11d48"
            primary_hover = "#e11d48" if dark else "#be123c"
            btn_text = "■ Stop fping"
            btn_fg = "#ffffff"
        else:
            primary = "#3ecf8e" if dark else "#059669"
            primary_hover = "#34b27b" if dark else "#047857"
            btn_text = "▶ Start fping"
            btn_fg = "#0b0d11" if dark else "#ffffff"
        self.start_btn.setText(btn_text)

        font_stack = '-apple-system, BlinkMacSystemFont, "Segoe UI", "Inter", "Ubuntu", "Liberation Sans", "DejaVu Sans", sans-serif'
        mono_font_stack = '"JetBrains Mono", "Ubuntu Mono", "Liberation Mono", "DejaVu Sans Mono", "Consolas", monospace'

        qss = f"""
        QMainWindow, QWidget {{
            background-color: {bg_main};
            color: {text_main};
            font-family: {font_stack};
            font-size: 12px;
        }}
        QFrame#cardFrame {{
            background-color: {bg_card};
            color: {text_main};
            border: 1px solid {border_subtle};
            border-radius: 9px;
        }}
        QFrame#metricCard {{
            background-color: {bg_card};
            border: 1px solid {border_subtle};
            border-radius: 8px;
        }}
        QLabel#metricTitle {{
            color: {text_caption};
            font-size: 10px;
            font-weight: 700;
            letter-spacing: 0.4px;
            text-transform: uppercase;
        }}
        QLabel#metricValue {{
            color: {text_main};
            font-size: 15px;
            font-weight: 700;
            font-family: {mono_font_stack};
            letter-spacing: -0.3px;
        }}
        QLabel#metricSub {{
            color: {text_muted};
            font-size: 10px;
        }}
        QSplitter::handle {{
            background: {border_subtle};
            width: 5px;
            height: 5px;
        }}
        QSplitter::handle:hover {{
            background: {t["accent"]};
        }}
        QLabel {{
            color: {text_main};
            background: transparent;
        }}
        QLabel#appTitle {{
            font-size: 16px;
            font-weight: 800;
            letter-spacing: 0.4px;
            color: {text_main};
        }}
        QLabel#nocBadge {{
            background-color: {"rgba(62, 207, 142, 0.12)" if dark else "#dcfce7"};
            color: {"#3ecf8e" if dark else "#15803d"};
            border: 1px solid {"rgba(62, 207, 142, 0.35)" if dark else "#86efac"};
            border-radius: 4px;
            padding: 1px 6px;
            font-size: 9px;
            font-weight: 700;
            letter-spacing: 0.6px;
        }}
        QLabel#linuxBadge {{
            background-color: {"rgba(0, 229, 255, 0.10)" if dark else "#e0f2fe"};
            color: {"#00e5ff" if dark else "#0369a1"};
            border: 1px solid {"rgba(0, 229, 255, 0.28)" if dark else "#7dd3fc"};
            border-radius: 4px;
            padding: 1px 6px;
            font-size: 9px;
            font-weight: 700;
            letter-spacing: 0.5px;
        }}
        QLabel#appSubtitle {{
            color: {text_muted};
            font-size: 11px;
            font-weight: 400;
        }}
        QLabel#appFooter {{
            color: {text_caption};
            font-size: 11px;
            font-family: {mono_font_stack};
        }}
        QLabel#sectionCaption {{
            color: {text_caption};
            font-size: 10px;
            font-weight: 700;
            letter-spacing: 0.5px;
            text-transform: uppercase;
        }}
        QLabel#paramLabel {{
            color: {text_muted};
            font-size: 11px;
            font-weight: 600;
        }}
        QLabel#strongLabel {{
            color: {text_main};
            font-weight: 700;
            font-size: 11px;
            letter-spacing: 0.5px;
            text-transform: uppercase;
        }}
        QLabel#captionLabel {{
            color: {text_caption};
            font-size: 11px;
            font-family: {mono_font_stack};
        }}
        QLabel#healthyLabel {{
            color: {t["status_ok"]};
            font-weight: 600;
            font-size: 11px;
        }}
        QLineEdit, QSpinBox, QDoubleSpinBox {{
            background-color: {bg_input};
            color: {text_main};
            border: 1px solid {border_subtle};
            border-radius: 6px;
            padding: 3px 8px;
            selection-background-color: {primary};
            selection-color: {btn_fg};
            font-size: 12px;
        }}
        QLineEdit:focus, QSpinBox:focus, QDoubleSpinBox:focus {{
            border: 2px solid {border_focus};
        }}
        QLineEdit#searchBox {{
            padding: 3px 8px;
            font-size: 11px;
        }}
        QPushButton#primaryBtn {{
            background-color: {primary};
            color: {btn_fg};
            border: none;
            border-radius: 7px;
            font-weight: 700;
            font-size: 12px;
            letter-spacing: 0.2px;
            padding: 4px 14px;
        }}
        QPushButton#primaryBtn:hover {{
            background-color: {primary_hover};
        }}
        QPushButton#primaryBtn:disabled {{
            background-color: {t["disabled_bg"]};
            color: {t["disabled_fg"]};
        }}
        QPushButton#presetChip {{
            background-color: {bg_elevated};
            color: {text_muted};
            border: 1px solid {border_subtle};
            border-radius: 5px;
            font-size: 11px;
            font-weight: 600;
            padding: 2px 8px;
        }}
        QPushButton#presetChip:hover {{
            color: {text_main};
            border-color: {border_highlight};
            background-color: {t["bg_hover"]};
        }}
        QPushButton#presetChip:disabled {{
            color: {t["disabled_fg"]};
            background-color: {t["disabled_bg"]};
        }}
        QPushButton#secondaryBtn, QPushButton#exportBtn {{
            background-color: {bg_elevated};
            color: {text_main};
            border: 1px solid {border_subtle};
            border-radius: 6px;
            font-weight: 600;
            font-size: 11px;
            padding: 3px 10px;
        }}
        QPushButton#exportBtn {{
            padding: 3px 20px 3px 10px;
        }}
        QPushButton#secondaryBtn:hover, QPushButton#exportBtn:hover {{
            background-color: {t["bg_hover"]};
            border-color: {border_highlight};
        }}
        QPushButton#secondaryBtn:disabled, QPushButton#exportBtn:disabled {{
            color: {t["disabled_fg"]};
            border-color: {border_subtle};
            background-color: {t["disabled_bg"]};
        }}
        QPushButton#themeToggleBtn, QPushButton#headerChipBtn {{
            background-color: {bg_elevated};
            color: {text_main};
            border: 1px solid {border_subtle};
            border-radius: 6px;
            font-size: 11px;
            font-weight: 600;
            padding: 2px 9px;
        }}
        QPushButton#themeToggleBtn {{
            font-size: 13px;
            padding: 2px 6px;
        }}
        QPushButton#themeToggleBtn:hover, QPushButton#headerChipBtn:hover {{
            background-color: {t["bg_hover"]};
            border-color: {border_highlight};
        }}
        QPushButton#filterChipBtn {{
            background-color: {bg_elevated};
            color: {text_muted};
            border: 1px solid {border_subtle};
            border-radius: 6px;
            font-size: 11px;
            font-weight: 600;
            padding: 2px 9px;
        }}
        QPushButton#filterChipBtn:hover {{
            background-color: {t["bg_hover"]};
            color: {text_main};
            border-color: {border_highlight};
        }}
        QPushButton#filterChipBtn:checked {{
            background-color: {"rgba(62, 207, 142, 0.20)" if dark else "#dcfce7"};
            color: {"#6ee7b7" if dark else "#065f46"};
            border: 1px solid {t["accent"]};
        }}
        QTabWidget#nocTabs::pane {{
            border: 1px solid {border_subtle};
            border-radius: 7px;
            background-color: {bg_card};
            top: -1px;
        }}
        QTabBar::tab {{
            background-color: {bg_elevated};
            color: {text_muted};
            border: 1px solid {border_subtle};
            border-bottom: none;
            border-top-left-radius: 6px;
            border-top-right-radius: 6px;
            padding: 4px 11px;
            margin-right: 3px;
            font-size: 11px;
            font-weight: 600;
        }}
        QTabBar::tab:selected {{
            background-color: {bg_card};
            color: {text_main};
            border-color: {border_highlight};
        }}
        QTabBar::tab:hover:!selected {{
            background-color: {t["bg_hover"]};
            color: {text_main};
        }}
        QMenu {{
            background-color: {bg_card};
            color: {text_main};
            border: 1px solid {border_highlight};
            border-radius: 7px;
            padding: 4px;
            font-size: 11px;
        }}
        QMenu::item {{
            padding: 5px 12px;
            border-radius: 5px;
        }}
        QMenu::item:selected {{
            background-color: {t["bg_hover"]};
            color: {text_main};
        }}
        QTableWidget {{
            background-color: {bg_table};
            alternate-background-color: {t["bg_table_alt"]};
            color: {text_main};
            selection-background-color: {t["row_selected"]};
            selection-color: {text_main};
            gridline-color: {grid_color};
            border: 1px solid {border_subtle};
            border-radius: 8px;
            outline: none;
        }}
        QTableWidget:focus {{
            border: 2px solid {border_focus};
        }}
        QTableWidget::item {{
            color: {text_main};
            padding: 2px 7px;
            font-family: {mono_font_stack};
            font-size: 11px;
        }}
        QTableWidget::item:hover {{
            background-color: {t["row_hover"]};
        }}
        QTableWidget::item:selected {{
            background-color: {t["row_selected"]};
            color: {text_main};
        }}
        QHeaderView::section {{
            background-color: {header_bg};
            color: {header_text};
            border: none;
            border-bottom: 1px solid {border_subtle};
            border-right: 1px solid {grid_color};
            padding: 4px 10px 4px 7px;
            font-size: 10px;
            font-weight: 700;
            letter-spacing: 0.05em;
            text-transform: uppercase;
            font-family: {font_stack};
        }}
        QHeaderView {{
            background-color: {header_bg};
        }}
        QScrollBar:vertical, QScrollBar:horizontal {{
            background: {scroll_bg};
            border: none;
            width: 7px;
            height: 7px;
        }}
        QScrollBar::handle:vertical, QScrollBar::handle:horizontal {{
            background: {scroll_handle};
            border-radius: 3px;
        }}
        QScrollBar::handle:vertical:hover, QScrollBar::handle:horizontal:hover {{
            background: {scroll_hover};
        }}
        QTableWidget#liveTelemetryTable QScrollBar:vertical, QTableWidget#noReplyTable QScrollBar:vertical {{
            width: 8px;
            background: transparent;
            margin: 28px 2px 2px 2px;
        }}
        QTableWidget#liveTelemetryTable QScrollBar::handle:vertical, QTableWidget#noReplyTable QScrollBar::handle:vertical {{
            min-height: 40px;
            background: {scroll_handle};
            border-radius: 4px;
        }}
        QTableWidget#liveTelemetryTable QScrollBar::handle:vertical:hover, QTableWidget#noReplyTable QScrollBar::handle:vertical:hover {{
            background: {scroll_hover};
        }}
        QScrollBar::add-line, QScrollBar::sub-line {{
            height: 0;
            width: 0;
        }}
        QToolTip {{
            background-color: {bg_elevated};
            color: {text_main};
            border: 1px solid {border_subtle};
            padding: 4px 8px;
            border-radius: 6px;
            font-size: 11px;
        }}
        """
        self.setStyleSheet(qss)
        theme_name = "Dark" if dark else "Light"
        self.theme_btn.setText("☾" if dark else "☀")
        self.theme_btn.setToolTip(f"{theme_name} theme selected. Click to switch.")
        self.theme_btn.setAccessibleName(f"{theme_name} theme selected")

        if hasattr(self, "chart"):
            self.chart.set_dark(dark)
        if hasattr(self, "brand_icon"):
            self.brand_icon.set_dark(dark)
        if hasattr(self, "_sparkline_delegate"):
            self._sparkline_delegate.set_dark(dark)
        if hasattr(self, "inspector_panel"):
            self.inspector_panel.set_dark(dark)
        if hasattr(self, "events_table"):
            self._rebuild_events_table()

        if not self.is_monitoring:
            if self._stop_pending:
                self._set_status_stopping()
            else:
                self._set_status_idle()
        else:
            self._set_status_running()

        if self.host_data:
            down_hosts = [
                (h, d) for h, d in self.host_data.items()
                if self._is_down_status(d.get("last_status"))
            ]
            if not down_hosts:
                self.down_summary_label.setStyleSheet(
                    f"color: {'#3ecf8e' if dark else '#059669'}; font-weight: 600; background: transparent;"
                )
            else:
                self.down_summary_label.setStyleSheet(
                    f"color: {'#f43f5e' if dark else '#e11d48'}; font-weight: 600; background: transparent;"
                )

        self._refresh_table_row_themes()
        self.update_dns_pill()

    def _refresh_table_row_themes(self):
        dark = self._is_dark
        t = _theme_tokens(dark)
        text_color = QColor(t["text_main"])
        for table in (self.table, self.down_table):
            for row in range(table.rowCount()):
                for col in range(table.columnCount()):
                    item = table.item(row, col)
                    if item is not None:
                        item.setData(Qt.BackgroundRole, None)
                        if col == 1:
                            status = item.text()
                            if "Connected" in status:
                                item.setForeground(QColor(t["status_ok"]))
                            elif "No ICMP Reply" in status:
                                item.setForeground(QColor(t["status_warn"]))
                            elif any(k in status for k in ("Queued", "Idle")):
                                item.setForeground(QColor(t["text_muted"]))
                            else:
                                item.setForeground(QColor(t["status_err"]))
                        elif table is self.table and col in (3, 4, 5, 10):
                            item.setForeground(self._semantic_cell_color(col, item.data(Qt.UserRole), t))
                        else:
                            item.setForeground(text_color)

    @staticmethod
    def _semantic_cell_color(col: int, val: object, t: dict[str, str]) -> QColor:
        try:
            num = float(val)
        except (TypeError, ValueError):
            return QColor(t["text_main"])
        if not math.isfinite(num):
            return QColor(t["text_muted"])
        if col == 3:
            if num >= 250.0:
                return QColor(t["status_err"])
            if num >= 100.0:
                return QColor(t["status_warn"])
        elif col == 4:
            if num >= 20.0:
                return QColor(t["status_err"])
            if num > 0.0:
                return QColor(t["status_warn"])
        elif col == 5:
            if num > 0:
                return QColor(t["status_err"])
        elif col == 10:
            if num >= 50.0:
                return QColor(t["status_err"])
            if num >= 20.0:
                return QColor(t["status_warn"])
        return QColor(t["text_main"])

    def _set_status_idle(self):
        dark = self._is_dark
        bg = "rgba(255, 255, 255, 0.05)" if dark else "rgba(0, 0, 0, 0.04)"
        border = "rgba(255, 255, 255, 0.08)" if dark else "rgba(0, 0, 0, 0.08)"
        text = "#8c94a0" if dark else "#64748b"
        self.status_pill.setText("● IDLE")
        self.status_pill.setStyleSheet(
            f"background: {bg}; color: {text}; border: 1px solid {border}; "
            "border-radius: 6px; font-weight: 700; font-size: 10px; letter-spacing: 0.8px; padding: 3px 10px; "
            'font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Ubuntu", sans-serif;'
        )

    def _set_status_running(self):
        dark = self._is_dark
        bg = "rgba(62, 207, 142, 0.12)" if dark else "rgba(5, 150, 105, 0.08)"
        border = "rgba(62, 207, 142, 0.40)" if dark else "rgba(5, 150, 105, 0.35)"
        text = "#3ecf8e" if dark else "#059669"
        self.status_pill.setText("● LIVE TELEMETRY")
        self.status_pill.setStyleSheet(
            f"background: {bg}; color: {text}; border: 1px solid {border}; "
            "border-radius: 6px; font-weight: 700; font-size: 10px; letter-spacing: 0.8px; padding: 3px 10px; "
            'font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Ubuntu", sans-serif;'
        )

    def _set_status_stopping(self):
        dark = self._is_dark
        bg = "rgba(251, 191, 36, 0.12)" if dark else "rgba(217, 119, 6, 0.08)"
        border = "rgba(251, 191, 36, 0.40)" if dark else "rgba(217, 119, 6, 0.35)"
        text = "#fbbf24" if dark else "#d97706"
        self.status_pill.setText("● TERMINATING")
        self.status_pill.setStyleSheet(
            f"background: {bg}; color: {text}; border: 1px solid {border}; "
            "border-radius: 6px; font-weight: 700; font-size: 10px; letter-spacing: 0.8px; padding: 3px 10px; "
            'font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Ubuntu", sans-serif;'
        )

    # ------------------------------------------------------------------ DNS Management
    def update_dns_pill(self, count: int | None = None):
        if not hasattr(self, "dns_issues_btn"):
            return
        if count is None:
            count = sum(
                1 for data in self.host_data.values()
                if data.get("last_status") == "DNS Error"
            )
        dark = self._is_dark
        if count == 0:
            self.dns_issues_btn.setText("0 DNS Issues")
            if dark:
                self.dns_issues_btn.setStyleSheet("""
                    QPushButton#dnsIssuesBtn {
                        background-color: #1a1f27;
                        color: #8c94a0;
                        border: 1px solid rgba(255, 255, 255, 0.08);
                        border-radius: 6px;
                        padding: 3px 10px;
                        font-size: 11px;
                        font-weight: 600;
                        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Ubuntu", sans-serif;
                    }
                    QPushButton#dnsIssuesBtn:hover {
                        background-color: #242b35;
                        color: #ededed;
                        border-color: rgba(255, 255, 255, 0.16);
                    }
                """)
            else:
                self.dns_issues_btn.setStyleSheet("""
                    QPushButton#dnsIssuesBtn {
                        background-color: #f1f5f9;
                        color: #475569;
                        border: 1px solid rgba(0, 0, 0, 0.08);
                        border-radius: 6px;
                        padding: 3px 10px;
                        font-size: 11px;
                        font-weight: 600;
                        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Ubuntu", sans-serif;
                    }
                    QPushButton#dnsIssuesBtn:hover {
                        background-color: #e2e8f0;
                        color: #0f172a;
                        border-color: rgba(0, 0, 0, 0.15);
                    }
                """)
        else:
            self.dns_issues_btn.setText(f"⚠ {count} DNS Issue{'s' if count != 1 else ''}")
            if dark:
                self.dns_issues_btn.setStyleSheet("""
                    QPushButton#dnsIssuesBtn {
                        background-color: rgba(251, 191, 36, 0.15);
                        color: #fbbf24;
                        border: 1px solid rgba(251, 191, 36, 0.45);
                        border-radius: 6px;
                        padding: 3px 10px;
                        font-size: 11px;
                        font-weight: 700;
                        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Ubuntu", sans-serif;
                    }
                    QPushButton#dnsIssuesBtn:hover {
                        background-color: rgba(251, 191, 36, 0.25);
                        border: 1px solid #fbbf24;
                    }
                """)
            else:
                self.dns_issues_btn.setStyleSheet("""
                    QPushButton#dnsIssuesBtn {
                        background-color: rgba(245, 158, 11, 0.12);
                        color: #b45309;
                        border: 1px solid rgba(245, 158, 11, 0.35);
                        border-radius: 6px;
                        padding: 3px 10px;
                        font-size: 11px;
                        font-weight: 700;
                        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Ubuntu", sans-serif;
                    }
                    QPushButton#dnsIssuesBtn:hover {
                        background-color: rgba(245, 158, 11, 0.20);
                        border: 1px solid #d97706;
                    }
                """)

    def open_dns_issues_dialog(self):
        dns_issues = [
            (host, data)
            for host, data in self.host_data.items()
            if data.get("last_status") == "DNS Error"
        ]
        dlg = DNSIssuesDialog(dns_issues, dark=self._is_dark, parent=self)
        dlg.exec()

    @Slot(str)
    def remove_host_row(self, host: str):
        col0_item = self._host_items.pop(host, None)
        if col0_item is not None:
            row = col0_item.row()
            if row >= 0:
                self.table.removeRow(row)
                return
        for r in range(self.table.rowCount()):
            it = self.table.item(r, 0)
            if it and it.text() == host:
                self.table.removeRow(r)
                break

    # ------------------------------------------------------------------ Helpers
    _is_down_status = staticmethod(is_down_status)
    _compute_host_stats = staticmethod(compute_host_stats)

    def _open_file_dialog(self, title, name_filter, save=False, default_name="", default_suffix=""):
        dialog = QFileDialog(self, title)
        dialog.setOption(QFileDialog.Option.DontUseNativeDialog, True)
        dialog.setViewMode(QFileDialog.ViewMode.Detail)
        dialog.setNameFilter(name_filter)
        dialog.setOption(QFileDialog.Option.ReadOnly, not save)
        start_dir = os.path.dirname(os.path.abspath(__file__))
        if os.path.isdir(start_dir):
            dialog.setDirectory(start_dir)
        if save:
            dialog.setAcceptMode(QFileDialog.AcceptMode.AcceptSave)
            dialog.setFileMode(QFileDialog.FileMode.AnyFile)
            if default_suffix:
                dialog.setDefaultSuffix(default_suffix)
            if default_name:
                dialog.selectFile(default_name)
        else:
            dialog.setAcceptMode(QFileDialog.AcceptMode.AcceptOpen)
            dialog.setFileMode(QFileDialog.FileMode.ExistingFile)
        if dialog.exec():
            selected = dialog.selectedFiles()
            if selected:
                path = selected[0]
                if default_suffix and not path.lower().endswith("." + default_suffix.lower()):
                    path = path + "." + default_suffix
                return path
        return ""

    def _msg(self, title, text, icon=QMessageBox.Information):
        box = QMessageBox(self)
        box.setWindowTitle(title)
        box.setTextFormat(Qt.PlainText)
        box.setText(text)
        box.setIcon(icon)
        box.setStandardButtons(QMessageBox.Ok)
        dark = self._is_dark
        bg = "#111726" if dark else "#ffffff"
        text_c = "#f8fafc" if dark else "#0f172a"
        border_c = "rgba(255, 255, 255, 0.08)" if dark else "rgba(0, 0, 0, 0.08)"
        btn_bg = "#6366f1" if dark else "#4f46e5"
        btn_hover = "#4f46e5" if dark else "#4338ca"
        box.setStyleSheet(f"""
            QMessageBox {{
                background-color: {bg};
                color: {text_c};
                font-family: "Segoe UI", sans-serif;
                border: 1px solid {border_c};
                border-radius: 12px;
            }}
            QLabel {{
                color: {text_c};
                font-size: 12px;
            }}
            QPushButton {{
                background-color: {btn_bg};
                color: #ffffff;
                border: none;
                border-radius: 8px;
                padding: 6px 18px;
                min-width: 60px;
                font-weight: 600;
                font-size: 12px;
            }}
            QPushButton:hover {{
                background-color: {btn_hover};
            }}
        """)
        box.exec()

    def _confirm(self, title, text):
        box = QMessageBox(self)
        box.setWindowTitle(title)
        box.setTextFormat(Qt.PlainText)
        box.setText(text)
        box.setIcon(QMessageBox.Question)
        box.setStandardButtons(QMessageBox.Yes | QMessageBox.No)
        box.setDefaultButton(QMessageBox.No)
        dark = self._is_dark
        bg = "#111726" if dark else "#ffffff"
        text_c = "#f8fafc" if dark else "#0f172a"
        border_c = "rgba(255, 255, 255, 0.08)" if dark else "rgba(0, 0, 0, 0.08)"
        btn_bg = "#6366f1" if dark else "#4f46e5"
        btn_hover = "#4f46e5" if dark else "#4338ca"
        sec_bg = "#141b2d" if dark else "#f1f5f9"
        sec_hover = "#1e293b" if dark else "#e2e8f0"
        sec_text = "#f8fafc" if dark else "#0f172a"
        box.setStyleSheet(f"""
            QMessageBox {{
                background-color: {bg};
                color: {text_c};
                font-family: "Segoe UI", sans-serif;
                border: 1px solid {border_c};
                border-radius: 12px;
            }}
            QLabel {{
                color: {text_c};
                font-size: 12px;
            }}
            QPushButton {{
                background-color: {sec_bg};
                color: {sec_text};
                border: 1px solid {border_c};
                border-radius: 8px;
                padding: 6px 18px;
                min-width: 60px;
                font-weight: 600;
                font-size: 12px;
            }}
            QPushButton:hover {{
                background-color: {sec_hover};
            }}
            QPushButton:default {{
                background-color: {btn_bg};
                color: #ffffff;
                border: none;
            }}
            QPushButton:default:hover {{
                background-color: {btn_hover};
            }}
        """)
        return box.exec() == QMessageBox.Yes

    # ------------------------------------------------------------------ Import / Config
    def import_hosts_from_file(self):
        file_path = self._open_file_dialog(
            "Import Host List",
            "Host Lists (*.txt *.csv);;Text Files (*.txt);;CSV Files (*.csv);;All Files (*)",
            save=False,
        )
        if not file_path:
            return

        try:
            hosts = []
            seen = set()
            header_tokens = {
                "host", "hostname", "ip", "ip address", "ip_address",
                "ipv4", "ipv6", "address", "host/ip", "target", "domain", "fqdn",
            }
            header_word_re = re.compile(
                r"(?:^|[_\s/-])(ip|ipv4|ipv6|host|hostname|target|address|fqdn)(?:$|[_\s/-])"
            )

            def _is_header_label(label: str) -> bool:
                clean = label.strip().strip("\"'").lower()
                if not clean or "." in clean:
                    return False
                if clean in header_tokens:
                    return True
                return bool(header_word_re.search(clean))

            def add_host(value):
                value = str(value).split("#", 1)[0].strip().strip("\"'")
                if not value or _is_header_label(value):
                    return

                for segment in re.split(r"[,;\t]+", value):
                    segment = segment.strip().strip("\"'")
                    if not segment:
                        continue
                    paren = re.search(r"\(([^()]+)\)", segment)
                    if paren:
                        outside = re.sub(r"\([^()]*\)", "", segment).strip().strip("\"'")
                        inside = paren.group(1).strip().strip("\"'")
                        outside_is_target = bool(outside and " " not in outside and ("." in outside or ":" in outside or "/" in outside))
                        inside_is_target = bool(inside and " " not in inside and ("." in inside or ":" in inside or "/" in inside))
                        if inside_is_target and not outside_is_target:
                            segment = inside
                        elif outside_is_target:
                            segment = outside
                        elif inside and " " not in inside:
                            segment = inside
                        else:
                            segment = outside or inside
                    for candidate in re.split(r"\s+", segment):
                        candidate = candidate.strip().strip("\"'")
                        if not candidate or _is_header_label(candidate):
                            continue
                        normalized = candidate.casefold()
                        if normalized not in seen:
                            seen.add(normalized)
                            hosts.append(candidate)

            if file_path.lower().endswith(".csv"):
                with open(file_path, "r", encoding="utf-8-sig", newline="") as f:
                    rows = [r for r in csv.reader(f) if any(c.strip() for c in r) and not r[0].lstrip().startswith("#")]
                if rows:
                    headers = [c.strip().strip("\"'").lower() for c in rows[0]]
                    ip_cols = [i for i, h in enumerate(headers) if _is_header_label(h)]
                    if ip_cols:
                        preferred = next(
                            (i for i, h in enumerate(headers) if h in {"ip", "ip address", "ip_address", "host", "hostname", "target", "host/ip"}),
                            ip_cols[0],
                        )
                        for row in rows[1:]:
                            if preferred < len(row):
                                add_host(row[preferred])
                            elif row:
                                add_host(row[0])
                    else:
                        for row in rows:
                            for cell in row:
                                add_host(cell)
            else:
                with open(file_path, "r", encoding="utf-8-sig") as f:
                    for line in f:
                        line = line.split("#", 1)[0].strip()
                        if line:
                            add_host(line)

            if not hosts:
                self._msg("No Hosts Found", "No usable hosts found in file.", QMessageBox.Warning)
                return

            current = [h.strip() for h in self.host_entry.text().split(",") if h.strip()]
            merged = []
            seen_merged = set()
            for host in current + hosts:
                key = host.casefold()
                if key not in seen_merged:
                    seen_merged.add(key)
                    merged.append(host)
            self.host_entry.setText(", ".join(merged))
            self._msg("Hosts Imported", f"Successfully imported {len(hosts)} host(s).")
        except Exception as e:
            self._msg("Import Error", f"Failed to import file:\n{e}", QMessageBox.Critical)

    def save_config(self):
        config = {
            "hosts": self.host_entry.text(),
            "packet_size": self.packet_spin.value(),
            "interval": self.interval_spin.value(),
            "timeout": self.timeout_spin.value(),
            "send_gap_ms": self.send_gap_spin.value(),
            "history_points": self.history_spin.value(),
            "dark_theme": self._is_dark,
            "compact_rows": self._compact_rows,
            "config_collapsed": self._config_collapsed,
            "lower_collapsed": self._lower_collapsed,
            "chart_mode": self._chart_mode,
            "show_p95_line": self._show_p95_line,
            "right_tab_index": self.right_tabs.currentIndex() if hasattr(self, "right_tabs") else 0,
            "window_width": self.width(),
            "window_height": self.height(),
            "is_maximized": self.isMaximized(),
        }
        if self.main_splitter is not None:
            config["main_splitter_sizes"] = self.main_splitter.sizes()
        if self.vertical_splitter is not None:
            config["vertical_splitter_sizes"] = self.vertical_splitter.sizes()
        if self.lower_splitter is not None:
            config["lower_splitter_sizes"] = self.lower_splitter.sizes()
        config_path = Path(self._config_file)
        temporary_path = None
        try:
            config_path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                "w",
                encoding="utf-8",
                dir=config_path.parent,
                prefix=f".{config_path.name}.",
                suffix=".tmp",
                delete=False,
            ) as config_file:
                json.dump(config, config_file, indent=2)
                config_file.flush()
                os.fsync(config_file.fileno())
                temporary_path = Path(config_file.name)
            os.replace(temporary_path, config_path)
            temporary_path = None
            self._msg("Config Saved", f"Settings saved to {config_path}")
        except (OSError, TypeError, ValueError) as error:
            self._msg("Error", f"Failed to save config:\n{error}", QMessageBox.Critical)
        finally:
            if temporary_path is not None:
                temporary_path.unlink(missing_ok=True)

    def load_config(self):
        config_path = Path(self._config_file)
        if not config_path.exists():
            return
        try:
            config = json.loads(config_path.read_text(encoding="utf-8"))
            if not isinstance(config, dict):
                raise ValueError("The config root must be a JSON object.")

            hosts = config.get("hosts")
            if hosts is not None:
                if not isinstance(hosts, str):
                    raise ValueError("The 'hosts' setting must be text.")
            pending_values = {}
            for key, control, integer_only in (
                ("packet_size", self.packet_spin, True),
                ("timeout", self.timeout_spin, False),
                ("interval", self.interval_spin, False),
                ("send_gap_ms", self.send_gap_spin, True),
                ("history_points", self.history_spin, True),
            ):
                if key not in config:
                    continue
                value = config[key]
                if isinstance(value, bool) or not isinstance(value, (int, float)):
                    raise ValueError(f"The '{key}' setting must be numeric.")
                if integer_only and not isinstance(value, int):
                    raise ValueError(f"The '{key}' setting must be an integer.")
                if not math.isfinite(value):
                    raise ValueError(f"The '{key}' setting must be finite.")
                minimum = 0.1 if key == "interval" else control.minimum()
                maximum = control.maximum()
                if value < minimum or value > maximum:
                    raise ValueError(
                        f"The '{key}' setting must be between {minimum} and {maximum}."
                    )
                pending_values[key] = value

            dark_theme = self._is_dark
            if "dark_theme" in config:
                if not isinstance(config["dark_theme"], bool):
                    raise ValueError("The 'dark_theme' setting must be true or false.")
                dark_theme = config["dark_theme"]

            is_maximized = False
            if "is_maximized" in config:
                if not isinstance(config["is_maximized"], bool):
                    raise ValueError("The 'is_maximized' setting must be true or false.")
                is_maximized = config["is_maximized"]

            compact_rows = self._compact_rows
            if "compact_rows" in config:
                if not isinstance(config["compact_rows"], bool):
                    raise ValueError("The 'compact_rows' setting must be true or false.")
                compact_rows = config["compact_rows"]

            config_collapsed = self._config_collapsed
            if "config_collapsed" in config:
                if not isinstance(config["config_collapsed"], bool):
                    raise ValueError("The 'config_collapsed' setting must be true or false.")
                config_collapsed = config["config_collapsed"]

            lower_collapsed = self._lower_collapsed
            if "lower_collapsed" in config:
                if not isinstance(config["lower_collapsed"], bool):
                    raise ValueError("The 'lower_collapsed' setting must be true or false.")
                lower_collapsed = config["lower_collapsed"]

            chart_mode = self._chart_mode
            if "chart_mode" in config:
                if config["chart_mode"] not in ("all", "worst", "selected"):
                    raise ValueError("The 'chart_mode' setting must be 'all', 'worst', or 'selected'.")
                chart_mode = config["chart_mode"]

            show_p95_line = self._show_p95_line
            if "show_p95_line" in config:
                if not isinstance(config["show_p95_line"], bool):
                    raise ValueError("The 'show_p95_line' setting must be true or false.")
                show_p95_line = config["show_p95_line"]

            right_tab_index = self.right_tabs.currentIndex() if hasattr(self, "right_tabs") else 0
            if "right_tab_index" in config:
                if isinstance(config["right_tab_index"], bool) or not isinstance(config["right_tab_index"], int):
                    raise ValueError("The 'right_tab_index' setting must be an integer.")
                right_tab_index = max(0, min(2, config["right_tab_index"]))

            # Apply only after every field passes validation, so malformed files
            # leave the complete set of defaults intact.
            if hosts is not None:
                self.host_entry.setText(hosts)
            for key, value in pending_values.items():
                {
                    "packet_size": self.packet_spin,
                    "timeout": self.timeout_spin,
                    "interval": self.interval_spin,
                    "send_gap_ms": self.send_gap_spin,
                    "history_points": self.history_spin,
                }[key].setValue(value)
            self._is_dark = dark_theme
            self.packet_size_bytes = self.packet_spin.value()
            self.ping_interval_seconds = self.interval_spin.value()
            self.send_gap_ms = self.send_gap_spin.value()
            self.graph_history_points = self.history_spin.value()
            self.timeout_seconds = self.timeout_spin.value()
            self._start_maximized = is_maximized

            if compact_rows != self._compact_rows:
                self.toggle_density()
            if config_collapsed != self._config_collapsed:
                self.toggle_config_panel()
            if lower_collapsed != self._lower_collapsed:
                self.toggle_lower_panel()
            self._show_p95_line = show_p95_line
            if hasattr(self, "p95_toggle_btn"):
                self.p95_toggle_btn.setChecked(show_p95_line)
            self.chart.set_show_p95_line(show_p95_line)
            self._chart_mode = chart_mode
            if hasattr(self, "chart_all_btn"):
                {"all": self.chart_all_btn, "worst": self.chart_worst_btn, "selected": self.chart_sel_btn}[chart_mode].setChecked(True)
            self.chart.set_mode_label({"all": "", "worst": "WORST 10", "selected": "SELECTED HOST"}[chart_mode])
            if hasattr(self, "right_tabs"):
                self.right_tabs.setCurrentIndex(right_tab_index)

            if "window_width" in config and "window_height" in config and not is_maximized:
                try:
                    w = min(16384, int(config["window_width"]))
                    h = min(16384, int(config["window_height"]))
                    if w >= 760 and h >= 520:
                        self.resize(w, h)
                except (ValueError, TypeError, OverflowError):
                    pass
            if is_maximized and self.isVisible():
                self.showMaximized()
            for splitter_key, splitter in (
                ("main_splitter_sizes", self.main_splitter),
                ("vertical_splitter_sizes", self.vertical_splitter),
                ("lower_splitter_sizes", self.lower_splitter),
            ):
                if splitter_key in config and splitter is not None:
                    try:
                        sizes = [min(16384, int(s)) for s in config[splitter_key]]
                        if len(sizes) == 2 and all(s > 0 for s in sizes):
                            splitter.setSizes(sizes)
                    except (ValueError, TypeError, OverflowError):
                        pass

            self.apply_style()
            self.chart.set_dark(self._is_dark)
            self.chart.update()
        except (OSError, json.JSONDecodeError, OverflowError, TypeError, ValueError) as error:
            self.config_warning = str(error)

    def _sync_host_period_minimum(self, _value=None):
        """Allow independent interval tuning; fping period floor is handled in calculate_fping_timing."""
        if sys.platform.startswith("linux") and fping_available():
            if self.interval_spin.value() < self.timeout_spin.value():
                self.interval_spin.setValue(self.timeout_spin.value())

    # ------------------------------------------------------------------ Monitoring
    def toggle_monitoring(self):
        if self.is_monitoring:
            self.stop_monitoring()
            return

        if not sys.platform.startswith("linux") or not fping_available():
            if not getattr(self, "_fallback_notice_shown", False):
                self._fallback_notice_shown = True
                engine_name = "internal asynchronous ICMP fallback engine"
                reason = "Running on non-Linux platform" if not sys.platform.startswith("linux") else "fping 5.0+ not detected in PATH"
                self._msg(
                    "Fallback Engine Active",
                    f"{reason}. Monitoring will proceed using the {engine_name}.\n\nNote: Raw ICMP sockets may require administrative privileges or setcap.",
                    QMessageBox.Information,
                )

        try:
            self.hosts, duplicate_count = normalize_targets(self.host_entry.text())
        except ValueError as error:
            self._msg("Invalid Targets", str(error), QMessageBox.Warning)
            return

        if not self.hosts:
            self._msg("No Hosts", "Please enter at least one target host.", QMessageBox.Warning)
            return

        raw_hosts_input = self.host_entry.text()
        if "/" not in raw_hosts_input:
            self.host_entry.setText(", ".join(self.hosts))
        if duplicate_count:
            self._msg(
                "Duplicate Targets Removed",
                f"Monitoring each target once; removed {duplicate_count} duplicate entr{'y' if duplicate_count == 1 else 'ies'}.",
                QMessageBox.Information,
            )

        self.packet_size_bytes = self.packet_spin.value()
        self.ping_interval_seconds = self.interval_spin.value()
        self.send_gap_ms = self.send_gap_spin.value()
        self.graph_history_points = self.history_spin.value()
        self.timeout_seconds = self.timeout_spin.value()
        (
            self.effective_period_ms,
            _timeout_ms,
            self.effective_send_gap_ms,
        ) = calculate_fping_timing(
            len(self.hosts),
            self.ping_interval_seconds,
            self.timeout_seconds,
            self.send_gap_ms,
        )

        self.host_data.clear()
        self._host_items.clear()
        self._down_host_items.clear()
        self._dirty_hosts.clear()
        self._host_metrics_cache.clear()
        self._last_down_signature = None
        self.table.setRowCount(0)
        self.down_table.setRowCount(0)
        self.chart.set_selected_host(None)
        self.chart.set_data({}, self.graph_history_points)
        if hasattr(self, "inspector_panel"):
            self.inspector_panel.set_host(None, None)
        self.update_dns_pill(0)
        self._session_start_ts = time.monotonic()
        self._session_elapsed_secs = 0.0
        self._last_total_checks = 0
        self._last_rate_ts = self._session_start_ts
        self._probe_rate_pps = 0.0

        self._run_id += 1
        t = _theme_tokens(self._is_dark)
        text_color = QColor(t["text_main"])
        queued_color = QColor(t["text_muted"])
        mono_font = self._mono_font
        numeric_cols = {2, 3, 4, 5, 6, 7, 8, 9, 10}
        right_cols = {2, 3, 4, 5, 6, 7, 8, 9, 10, 12}
        self.table.setUpdatesEnabled(False)
        try:
            for host in self.hosts:
                self.host_data[host] = create_host_record(host, self.graph_history_points)
                row = self.table.rowCount()
                self.table.insertRow(row)
                values = [host, "◌ Queued", "0/0", "—", "0%", "0", "—", "—", "—", "—", "—", "", "-"]
                sort_vals = {
                    2: 0, 3: float("inf"), 4: 0.0, 5: 0,
                    6: float("inf"), 7: float("inf"), 8: float("inf"), 9: float("inf"), 10: float("inf"),
                }
                for col, value in enumerate(values):
                    item = SortableTableWidgetItem(str(value), numeric=col in numeric_cols, sort_value=sort_vals.get(col))
                    align = Qt.AlignCenter if col == 11 else (Qt.AlignRight if col in right_cols else Qt.AlignLeft)
                    item.setTextAlignment(align | Qt.AlignVCenter)
                    if col in numeric_cols or col == 12:
                        item.setFont(mono_font)
                    item.setForeground(queued_color if col == 1 else text_color)
                    self.table.setItem(row, col, item)
                    if col == 0:
                        self._host_items[host] = item
        finally:
            self.table.setUpdatesEnabled(True)

        self.is_monitoring = True
        self._stop_pending = False
        self._record_event("INFO", "SYSTEM", f"Started fping monitoring {len(self.hosts)} target(s) • period={self.ping_interval_seconds}s")
        self._rebuild_events_table()
        self._events_dirty = False
        self._update_filter_chip_counts()
        if self.search_box.text().strip() or self._status_filter != "all":
            self.filter_table(self.search_box.text())
        else:
            self.host_count_label.setText(f"0 up / {len(self.host_data)} total")
        self.set_controls_enabled(False)
        self.start_btn.setText("■ Stop fping")
        self.apply_style()
        self._set_status_running()
        self._set_export_enabled(False)
        self.clear_btn.setEnabled(False)
        task = ProbeTask(
            run_id=self._run_id,
            targets=self.hosts,
            payload_size=self.packet_size_bytes,
            timeout=self.timeout_seconds,
            interval=self.ping_interval_seconds,
            send_gap_ms=self.send_gap_ms,
            emit_individual=False,
        )
        if hasattr(task.signals, "batch_completed"):
            task.signals.batch_completed.connect(self._handle_probe_batch)
        else:
            task.signals.completed.connect(self._handle_probe_result)
        task.signals.finished.connect(self._handle_probe_task_finished)
        self.probe_task = task
        self.probe_pool.start(task)

    def stop_monitoring(self):
        if not self.is_monitoring:
            return
        self.is_monitoring = False
        self._stop_pending = True
        if self.probe_task is not None:
            self.probe_task.request_stop()
            self.set_controls_enabled(False)
            self.start_btn.setText("Stopping fping…")
            self.start_btn.setEnabled(False)
            self._set_status_stopping()
            self.footer_label.setText("Stopping fping and closing outstanding probes…")
        else:
            self._finalize_stop()

    def _finalize_stop(self):
        self._stop_pending = False
        self.probe_task = None
        if self._session_start_ts is not None:
            self._session_elapsed_secs = max(self._session_elapsed_secs, time.monotonic() - self._session_start_ts)
            self._session_start_ts = None
        self.set_controls_enabled(True)
        self.start_btn.setEnabled(True)
        self.start_btn.setText("▶ Start fping")
        self.apply_style()
        self._set_status_idle()
        self._set_export_enabled(bool(self.host_data))
        self.clear_btn.setEnabled(bool(self.host_data))
        if self.host_data:
            self._record_event("INFO", "SYSTEM", "Monitoring session stopped")
        self.refresh_dashboard()
        if self.host_data and self._confirm(
            "Export Report", "Monitoring stopped. Export performance report summary?"
        ):
            self.export_report_summary()

    @Slot(int)
    def _handle_probe_task_finished(self, run_id):
        if run_id != self._run_id:
            return
        self.probe_task = None
        if self._stop_pending:
            self._finalize_stop()
        elif self.is_monitoring:
            self.is_monitoring = False
            self._finalize_stop()
            self._msg(
                "Probe Runner Stopped",
                "The background probe runner stopped unexpectedly. You can start monitoring again.",
                QMessageBox.Warning,
            )

    def _process_single_result(self, target, result, update_table=True, update_dns_badge=True):
        if target not in self.host_data:
            return
        data = self.host_data[target]
        prev_status = data.get("last_status")
        prev_latency = data.get("last_latency")
        result, sequence, latency, latency_text = record_probe_result(
            data, result, max_log_entries=self.MAX_LOG_ENTRIES
        )
        status = result.status

        if status == "DNS Error" and prev_status != "DNS Error":
            self._record_event("WARN", target, result.error or "DNS lookup failed")
        elif self._is_down_status(status) and not self._is_down_status(prev_status):
            self._record_event("ERR", target, f"Host down ({status})")
        elif status == "Connected" and self._is_down_status(prev_status):
            self._record_event("OK", target, f"Recovered ({latency:.1f} ms)")
            if latency is not None and latency >= 150.0:
                self._record_event("WARN", target, f"High latency spike: {latency:.1f} ms")
        elif status in ("Permission Denied", "Probe Error") and prev_status != status:
            self._record_event("ERR", target, result.error or status)
        elif status == "Connected" and latency is not None and latency >= 150.0 and (prev_latency is None or prev_latency < 150.0):
            self._record_event("WARN", target, f"High latency spike: {latency:.1f} ms")

        if not update_table:
            return

        if status == "DNS Error":
            data["had_dns_error"] = True
            self.remove_host_row(target)
            if update_dns_badge:
                self.update_dns_pill()
        else:
            if data.get("had_dns_error"):
                data["had_dns_error"] = False
                if update_dns_badge:
                    self.update_dns_pill()
            self._dirty_hosts.add(target)
            loss_pct = (
                round(((data["sent"] - data["received"]) / data["sent"]) * 100, 1)
                if data["sent"] else None
            )
            status_bullet_map = {
                "Connected": "● Connected",
                "No ICMP Reply": "○ No ICMP Reply",
                "Queued": "◌ Queued",
                "Idle": "◌ Idle",
                "Permission Denied": "▲ Permission Denied",
                "Probe Error": "▲ Probe Error",
                "Unreachable": "✕ Unreachable",
            }
            display_status = status_bullet_map.get(status, f"● {status}")
            row_values = (
                target,
                display_status,
                f"{data['received']}/{data['sent']}",
                latency_text,
                f"{loss_pct}%" if loss_pct is not None else "n/a",
                str(data["consecutive_fails"]),
            )
            sort_values = {
                2: sequence,
                3: latency if (status == "Connected" and latency is not None) else float("inf"),
                4: loss_pct if loss_pct is not None else float("-1"),
                5: data["consecutive_fails"],
            }
            self.update_row(target, row_values, sort_values=sort_values)

    @Slot(int, str, object)
    def _handle_probe_result(self, run_id, target, result):
        if run_id != self._run_id or (not self.is_monitoring and not getattr(self, "_stop_pending", False)):
            return
        self._process_single_result(target, result, update_table=True)

    @Slot(int, list)
    def _handle_probe_batch(self, run_id, batch):
        if run_id != self._run_id or (not self.is_monitoring and not getattr(self, "_stop_pending", False)):
            return
        if not batch:
            return
        self.table.setUpdatesEnabled(False)
        try:
            for item in batch:
                if isinstance(item, (tuple, list)) and len(item) == 2:
                    self._process_single_result(item[0], item[1], update_table=True, update_dns_badge=False)
        finally:
            self.table.setUpdatesEnabled(True)
        self.update_dns_pill()

    def set_controls_enabled(self, enabled):
        self.host_entry.setEnabled(enabled)
        self.import_btn.setEnabled(enabled)
        self.save_config_btn.setEnabled(enabled)
        self.packet_spin.setEnabled(enabled)
        self.interval_spin.setEnabled(enabled)
        self.timeout_spin.setEnabled(enabled)
        self.send_gap_spin.setEnabled(enabled)
        self.history_spin.setEnabled(enabled)
        for btn in self.preset_buttons:
            btn.setEnabled(enabled)

    def on_table_header_clicked(self, col: int):
        header = self.table.horizontalHeader()
        if self._active_sort_col == col:
            order = (
                Qt.DescendingOrder
                if self._active_sort_order == Qt.AscendingOrder
                else Qt.AscendingOrder
            )
        else:
            order = Qt.DescendingOrder if col in (3, 4, 5, 6, 7, 8, 9, 10) else Qt.AscendingOrder
        self._active_sort_col = col
        self._active_sort_order = order
        header.setSortIndicatorShown(True)
        header.setSortIndicator(col, order)
        self.table.sortItems(col, order)

    @Slot(str, object)
    def update_row(self, host, values, sort_values=None):
        col0_item = self._host_items.get(host)
        dark = self._is_dark
        t = _theme_tokens(dark)
        text_color = QColor(t["text_main"])
        numeric_cols = {2, 3, 4, 5, 6, 7, 8, 9, 10}
        right_cols = {2, 3, 4, 5, 6, 7, 8, 9, 10, 12}
        if col0_item is None:
            row = self.table.rowCount()
            self.table.insertRow(row)
            col0_item = SortableTableWidgetItem(str(values[0]))
            col0_item.setTextAlignment(Qt.AlignLeft | Qt.AlignVCenter)
            col0_item.setForeground(text_color)
            self.table.setItem(row, 0, col0_item)
            self._host_items[host] = col0_item
        row = col0_item.row()
        if row < 0:
            return
        mono_font = self._mono_font

        for col, value in enumerate(values):
            val_str = str(value)
            sv = sort_values.get(col) if sort_values else None
            item = self.table.item(row, col)
            if item is None:
                item = SortableTableWidgetItem(val_str, numeric=col in numeric_cols, sort_value=sv)
                align = Qt.AlignCenter if col == 11 else (Qt.AlignRight if col in right_cols else Qt.AlignLeft)
                item.setTextAlignment(align | Qt.AlignVCenter)
                if col in numeric_cols or col == 12:
                    item.setFont(mono_font)
                item.setForeground(text_color)
                self.table.setItem(row, col, item)
                if col == 0:
                    self._host_items[host] = item
            else:
                if hasattr(item, "set_value"):
                    item.set_value(val_str, sort_value=sv)
                else:
                    if sv is not None:
                        item.setData(Qt.UserRole, sv)
                    if item.text() != val_str:
                        item.setText(val_str)

            if col in (3, 4, 5, 10):
                item.setForeground(self._semantic_cell_color(col, sv, t))

        status = str(values[1])
        status_item = self.table.item(row, 1)
        if status_item is not None:
            if "Connected" in status:
                status_item.setForeground(QColor(t["status_ok"]))
            elif "No ICMP Reply" in status:
                status_item.setForeground(QColor(t["status_warn"]))
            elif any(k in status for k in ("Queued", "Idle")):
                status_item.setForeground(QColor(t["text_muted"]))
            else:
                status_item.setForeground(QColor(t["status_err"]))
            status_item.setToolTip(self.host_data.get(host, {}).get("last_error") or "")

        self._apply_row_visibility(row)

    def _is_host_degraded(self, data: dict, host: str | None = None) -> bool:
        if data.get("last_status") != "Connected":
            return False
        sent = data.get("sent", 0)
        recv = data.get("received", 0)
        if sent > 0 and recv < sent:
            return True
        last_lat = data.get("last_latency")
        if last_lat is not None and last_lat >= 150.0:
            return True
        if host is not None and host in self._host_metrics_cache:
            _p95, jit = self._host_metrics_cache[host]
            if jit is not None and jit >= 30.0:
                return True
            if last_lat is not None:
                return False
        valid = [float(v) for v in data.get("latencies", []) if v is not None and v >= 0]
        if valid and (valid[-1] >= 150.0 or calculate_rfc3550_jitter(valid) >= 30.0):
            return True
        return False

    def _row_matches_filter(self, row: int, query: str) -> bool:
        col0 = self.table.item(row, 0)
        col1 = self.table.item(row, 1)
        host = col0.text() if col0 else ""
        status = col1.text() if col1 else ""
        if query:
            if (query not in host.lower()) and (query not in status.lower()):
                return False
        mode = getattr(self, "_status_filter", "all")
        if mode == "all":
            return True
        data = self.host_data.get(host)
        if not data:
            return mode == "all"
        if mode == "online":
            return data.get("last_status") == "Connected"
        if mode == "degraded":
            return self._is_host_degraded(data, host)
        if mode == "down":
            return self._is_down_status(data.get("last_status"))
        return True

    def _apply_row_visibility(self, row: int):
        query = self.search_box.text().strip().lower()
        self.table.setRowHidden(row, not self._row_matches_filter(row, query))

    def _update_filter_chip_counts(self):
        if not hasattr(self, "filter_all_btn"):
            return
        total = 0
        online = 0
        degraded = 0
        down = 0
        for host, d in self.host_data.items():
            st = d.get("last_status")
            if st == "DNS Error":
                continue
            total += 1
            if st == "Connected":
                online += 1
                if self._is_host_degraded(d, host):
                    degraded += 1
            elif self._is_down_status(st):
                down += 1
        self.filter_all_btn.setText(f"All ({total})")
        self.filter_online_btn.setText(f"Online ({online})")
        self.filter_degraded_btn.setText(f"Degraded ({degraded})")
        self.filter_down_btn.setText(f"Down ({down})")

    def filter_table(self, text):
        query = text.strip().lower()
        visible_count = 0
        total_rows = self.table.rowCount()
        for row in range(total_rows):
            matches = self._row_matches_filter(row, query)
            self.table.setRowHidden(row, not matches)
            if matches:
                visible_count += 1

        if query or getattr(self, "_status_filter", "all") != "all":
            self.host_count_label.setText(f"Showing {visible_count} of {total_rows} targets")
        else:
            dns_issue_count = sum(1 for d in self.host_data.values() if d.get("last_status") == "DNS Error")
            up_count = sum(d.get("last_status") == "Connected" for d in self.host_data.values())
            if dns_issue_count > 0:
                self.host_count_label.setText(f"{up_count} up / {len(self.host_data) - dns_issue_count} monitored")
            else:
                self.host_count_label.setText(f"{up_count} up / {len(self.host_data)} total")

    def keyPressEvent(self, event):
        if event.matches(QKeySequence.Copy):
            focused = self.focusWidget()
            if focused == self.table or (isinstance(focused, QWidget) and focused.parent() == self.table):
                self._copy_table_selection(self.table)
                return
            elif focused == self.down_table or (isinstance(focused, QWidget) and focused.parent() == self.down_table):
                self._copy_table_selection(self.down_table)
                return
        super().keyPressEvent(event)

    def _copy_table_selection(self, table: QTableWidget):
        selected_ranges = table.selectedRanges()
        if not selected_ranges:
            current_row = table.currentRow()
            if current_row >= 0:
                row_vals = [
                    table.item(current_row, c).text() if table.item(current_row, c) else ""
                    for c in range(table.columnCount())
                ]
                QApplication.clipboard().setText("\t".join(row_vals))
            return
        lines = []
        for r_range in selected_ranges:
            for r in range(r_range.topRow(), r_range.bottomRow() + 1):
                if table.isRowHidden(r):
                    continue
                row_vals = [
                    table.item(r, c).text() if table.item(r, c) else ""
                    for c in range(r_range.leftColumn(), r_range.rightColumn() + 1)
                ]
                lines.append("\t".join(row_vals))
        if lines:
            QApplication.clipboard().setText("\n".join(lines))

    def _show_table_context_menu(self, pos):
        item = self.table.itemAt(pos)
        if not item:
            return
        row = item.row()
        host_item = self.table.item(row, 0)
        host = host_item.text() if host_item else ""
        menu = QMenu(self)
        copy_host_act = menu.addAction(f"Copy Host ({host})")
        copy_row_act = menu.addAction("Copy Selected Rows (TSV)")
        menu.addSeparator()
        inspect_act = menu.addAction("Inspect Telemetry Details")
        action = menu.exec(self.table.viewport().mapToGlobal(pos))
        if action == copy_host_act:
            QApplication.clipboard().setText(host)
        elif action == copy_row_act:
            self._copy_table_selection(self.table)
        elif action == inspect_act:
            data = self.host_data.get(host)
            if data:
                dlg = HostDetailDialog(host, data, dark=self._is_dark, parent=self)
                dlg.exec()

    def _show_down_table_context_menu(self, pos):
        item = self.down_table.itemAt(pos)
        if not item:
            return
        row = item.row()
        host_item = self.down_table.item(row, 0)
        host = host_item.text() if host_item else ""
        menu = QMenu(self)
        copy_host_act = menu.addAction(f"Copy Host ({host})")
        copy_row_act = menu.addAction("Copy Selected Rows (TSV)")
        menu.addSeparator()
        inspect_act = menu.addAction("Inspect Telemetry Details")
        action = menu.exec(self.down_table.viewport().mapToGlobal(pos))
        if action == copy_host_act:
            QApplication.clipboard().setText(host)
        elif action == copy_row_act:
            self._copy_table_selection(self.down_table)
        elif action == inspect_act:
            data = self.host_data.get(host)
            if data:
                dlg = HostDetailDialog(host, data, dark=self._is_dark, parent=self)
                dlg.exec()

    def on_table_double_click(self, index):
        row = index.row()
        host_item = self.table.item(row, 0)
        if host_item:
            host = host_item.text()
            data = self.host_data.get(host)
            if data:
                dlg = HostDetailDialog(host, data, dark=self._is_dark, parent=self)
                dlg.exec()

    def on_down_table_double_click(self, index):
        row = index.row()
        host_item = self.down_table.item(row, 0)
        if host_item:
            host = host_item.text()
            data = self.host_data.get(host)
            if data:
                dlg = HostDetailDialog(host, data, dark=self._is_dark, parent=self)
                dlg.exec()

    def clear_history(self):
        if self.is_monitoring or not self.host_data:
            return
        if not self._confirm("Clear History", "Remove all monitoring data and history?"):
            return
        self.host_data.clear()
        self._host_items.clear()
        self._down_host_items.clear()
        self._dirty_hosts.clear()
        self._host_metrics_cache.clear()
        self._last_down_signature = None
        self._active_sort_col = None
        self._active_sort_order = Qt.AscendingOrder
        self._session_start_ts = None
        self._session_elapsed_secs = 0.0
        self._last_total_checks = 0
        self._last_rate_ts = None
        self._probe_rate_pps = 0.0
        self.table.horizontalHeader().setSortIndicatorShown(False)
        self.table.setRowCount(0)
        self.down_table.setRowCount(0)
        self.host_count_label.setText("0 up / 0 total")
        self.down_summary_label.setText("No targets monitored")
        t = _theme_tokens(self._is_dark)
        self.down_summary_label.setStyleSheet(
            f"color: {t['status_ok']}; font-weight: 600; background: transparent;"
        )
        self.right_tabs.setTabText(0, "No Reply (0)")
        if hasattr(self, "inspector_panel"):
            self.inspector_panel.set_host(None, None)
        self._event_log.clear()
        self._events_dirty = False
        if hasattr(self, "events_table"):
            self._rebuild_events_table()
        self.chart.set_data({}, self.graph_history_points)
        self.update_dns_pill(0)
        self._update_filter_chip_counts()
        self._set_export_enabled(False)
        self.clear_btn.setEnabled(False)
        self.update_footer_stats()

    def _sync_extended_table_columns(self):
        """Synchronize columns 6..12 (Min/Avg/Max/P95/Jitter/Trend/Last Down) on dirty hosts."""
        targets = set(self._dirty_hosts)
        self._dirty_hosts.clear()
        for host, col0 in self._host_items.items():
            row = col0.row()
            if row >= 0 and self.table.item(row, 6) is None:
                targets.add(host)
        if not targets:
            return

        t = _theme_tokens(self._is_dark)
        muted_color = QColor(t["text_muted"])
        text_color = QColor(t["text_main"])
        mono_font = self._mono_font

        self.table.setUpdatesEnabled(False)
        try:
            for host in targets:
                data = self.host_data.get(host)
                col0 = self._host_items.get(host)
                if data is None or col0 is None:
                    continue
                row = col0.row()
                if row < 0:
                    continue

                _sent, _recv, _loss, min_lat, max_lat, avg_lat = compute_host_stats(data)
                valid = [float(v) for v in data.get("latencies", ()) if v is not None]
                p95_val = calculate_percentile(valid, 95.0) if valid else None
                jit_val = calculate_rfc3550_jitter(valid) if valid else None
                self._host_metrics_cache[host] = (p95_val, jit_val)

                last_down_full = str(data.get("last_down_time") or "-")
                last_down_disp = last_down_full[-8:] if len(last_down_full) >= 8 and last_down_full != "-" else last_down_full

                ext_specs = (
                    (6, f"{min_lat:.1f} ms" if min_lat is not None else "—", min_lat if min_lat is not None else float("inf"), True),
                    (7, f"{avg_lat:.1f} ms" if avg_lat is not None else "—", avg_lat if avg_lat is not None else float("inf"), True),
                    (8, f"{max_lat:.1f} ms" if max_lat is not None else "—", max_lat if max_lat is not None else float("inf"), True),
                    (9, f"{p95_val:.1f} ms" if p95_val is not None else "—", p95_val if p95_val is not None else float("inf"), True),
                    (10, f"{jit_val:.1f} ms" if jit_val is not None else "—", jit_val if jit_val is not None else float("inf"), True),
                    (12, last_down_disp, last_down_full, False),
                )
                for col, txt, sv, is_num in ext_specs:
                    item = self.table.item(row, col)
                    if item is None:
                        item = SortableTableWidgetItem(txt, numeric=is_num, sort_value=sv)
                        item.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
                        item.setFont(mono_font)
                        self.table.setItem(row, col, item)
                    else:
                        if hasattr(item, "set_value"):
                            item.set_value(txt, sort_value=sv)
                        elif item.text() != txt:
                            item.setText(txt)
                    if col == 10:
                        item.setForeground(self._semantic_cell_color(col, sv, t))
                    elif col == 12:
                        item.setForeground(muted_color if last_down_disp == "-" else QColor(t["status_warn"]))
                        if last_down_full != "-":
                            item.setToolTip(f"Last down: {last_down_full}")
                    else:
                        item.setForeground(text_color if txt != "—" else muted_color)

                # Col 11: Sparkline Trend (rendered by SparklineDelegate)
                trend_item = self.table.item(row, 11)
                trend_sv = avg_lat if avg_lat is not None else float("inf")
                if trend_item is None:
                    trend_item = SortableTableWidgetItem("", numeric=True, sort_value=trend_sv)
                    trend_item.setTextAlignment(Qt.AlignCenter)
                    self.table.setItem(row, 11, trend_item)
                else:
                    trend_item.setData(Qt.UserRole, trend_sv)
                trend_item.setData(Qt.UserRole + 1, list(data.get("latencies", ()))[-30:])
                trend_item.setData(Qt.UserRole + 2, data.get("last_status", ""))
        finally:
            self.table.setUpdatesEnabled(True)

    def refresh_dashboard(self):
        if not self.host_data:
            if getattr(self, "_events_dirty", False):
                self._events_dirty = False
                self._rebuild_events_table()
            self._update_filter_chip_counts()
            self.update_footer_stats()
            self.update_dns_pill(0)
            return

        dns_issue_count = sum(
            1 for data in self.host_data.values()
            if data.get("last_status") == "DNS Error"
        )
        if dns_issue_count > 0:
            for host, data in list(self.host_data.items()):
                if data.get("last_status") == "DNS Error" and host in self._host_items:
                    self.remove_host_row(host)

        self._sync_extended_table_columns()

        # Periodic controlled table re-sort (at most once per second, never on raw packet updates)
        if self._active_sort_col is not None:
            self.table.sortItems(self._active_sort_col, self._active_sort_order)

        self._update_filter_chip_counts()
        up_count = sum(data.get("last_status") == "Connected" for data in self.host_data.values())
        monitored_count = len(self.host_data) - dns_issue_count
        if self.search_box.text().strip() or self._status_filter != "all":
            self.filter_table(self.search_box.text())
        elif dns_issue_count > 0:
            self.host_count_label.setText(f"{up_count} up / {monitored_count} monitored")
        else:
            self.host_count_label.setText(f"{up_count} up / {len(self.host_data)} total")

        # Update chart according to TRACE MODE: all (top 20), worst (top 10 by loss/latency), selected (1 host)
        ordered_hosts = self.hosts if self.hosts else list(self.host_data.keys())
        chart_targets = {}
        candidate_count = 0
        if self._chart_mode == "selected":
            sel_host = getattr(self.chart, "_selected_host", None)
            for host in ordered_hosts:
                d = self.host_data.get(host)
                if d and d.get("last_status") != "DNS Error":
                    candidate_count += 1
            if sel_host and sel_host in self.host_data:
                d = self.host_data[sel_host]
                if d.get("last_status") in ("Connected", "No ICMP Reply", "Unreachable"):
                    chart_targets[sel_host] = d
        elif self._chart_mode == "worst":
            scored = []
            for host in ordered_hosts:
                d = self.host_data.get(host)
                if not d or d.get("last_status") == "DNS Error":
                    continue
                candidate_count += 1
                if d.get("last_status") in ("Connected", "No ICMP Reply", "Unreachable"):
                    sent = d.get("sent", 0)
                    recv = d.get("received", 0)
                    loss = ((sent - recv) / sent * 100.0) if sent else 0.0
                    avg = (d["latency_sum"] / d["latency_count"]) if d.get("latency_count") else 9999.0
                    scored.append((loss, avg, host, d))
            scored.sort(key=lambda x: (x[0], x[1]), reverse=True)
            for _, _, host, d in scored[:10]:
                chart_targets[host] = d
        else:
            MAX_CHART_HOSTS = 20
            for host in ordered_hosts:
                data = self.host_data.get(host)
                if not data or data.get("last_status") == "DNS Error":
                    continue
                candidate_count += 1
                if (
                    len(chart_targets) < MAX_CHART_HOSTS
                    and data.get("last_status") in ("Connected", "No ICMP Reply", "Unreachable")
                ):
                    chart_targets[host] = data
        self.chart.set_data(chart_targets, self.graph_history_points, total_candidates=candidate_count)
        self.update_dns_pill(dns_issue_count)

        if hasattr(self, "inspector_panel") and self.inspector_panel._host:
            insp_host = self.inspector_panel._host
            if insp_host in self.host_data:
                self.inspector_panel.refresh(self.host_data[insp_host])

        if getattr(self, "_events_dirty", False):
            self._events_dirty = False
            self._rebuild_events_table()

        pending_count = sum(
            1 for data in self.host_data.values()
            if data.get("checks", data.get("sent", 0)) == 0 and data.get("last_status") != "DNS Error"
        )
        down_hosts = [
            (host, data)
            for host, data in self.host_data.items()
            if self._is_down_status(data.get("last_status"))
        ]
        probe_issue_signature = tuple(
            (host, data.get("last_status"))
            for host, data in self.host_data.items()
            if data.get("last_status") in {"DNS Error", "Permission Denied", "Probe Error"}
        )
        signature = (
            tuple(
                (
                    host,
                    data.get("last_status"),
                    data.get("consecutive_fails", 0),
                    data.get("last_down_time", "-"),
                    data.get("last_error", ""),
                )
                for host, data in down_hosts
            ),
            pending_count,
            probe_issue_signature,
        )
        if signature != self._last_down_signature:
            self._last_down_signature = signature
            dark = self._is_dark
            t = _theme_tokens(dark)
            probe_issues = len(probe_issue_signature)
            summary_parts = []
            if down_hosts:
                summary_parts.append(f"{len(down_hosts)} of {monitored_count} down")
            if dns_issue_count:
                summary_parts.append(f"{dns_issue_count} DNS issue(s)")
            elif probe_issues:
                summary_parts.append(f"{probe_issues} probe issue(s)")
            if pending_count:
                summary_parts.append(f"{pending_count} awaiting first result")

            if summary_parts:
                self.down_summary_label.setText(" · ".join(summary_parts))
                if down_hosts:
                    color = t["status_err"]
                elif dns_issue_count or probe_issues:
                    color = t["status_warn"]
                else:
                    color = t["text_muted"]
                self.down_summary_label.setStyleSheet(
                    f"color: {color}; font-weight: 600; background: transparent;"
                )
            else:
                self.down_summary_label.setText("No current ICMP failures")
                self.down_summary_label.setStyleSheet(
                    f"color: {t['status_ok']}; font-weight: 600; background: transparent;"
                )
            self.right_tabs.setTabText(0, f"No Reply ({len(down_hosts)})")

            # In-place down table row synchronization with sorting suspended to prevent mid-loop row shifts
            was_sorting = self.down_table.isSortingEnabled()
            self.down_table.setSortingEnabled(False)
            self.down_table.setUpdatesEnabled(False)
            try:
                current_down_hosts = {h for h, _ in down_hosts}
                for host in list(self._down_host_items.keys()):
                    if host not in current_down_hosts:
                        item = self._down_host_items.pop(host, None)
                        if item:
                            r = item.row()
                            if r >= 0:
                                self.down_table.removeRow(r)

                if down_hosts:
                    text_color = QColor(t["text_main"])
                    muted_color = QColor(t["text_muted"])
                    mono_font = self._mono_font
                    for host, data in down_hosts:
                        sent = data["sent"]
                        received = data["received"]
                        loss = round(((sent - received) / sent) * 100, 1) if sent else None
                        detail = data.get("last_error") or "ICMP timeout"
                        values = [
                            host,
                            data.get("last_status", "Down"),
                            data.get("consecutive_fails", 0),
                            f"{loss}%" if loss is not None else "n/a",
                            data.get("last_down_time", "-"),
                            detail,
                        ]
                        sort_values = {
                            2: float(data.get("consecutive_fails", 0)),
                            3: float(loss if loss is not None else -1),
                        }
                        col0 = self._down_host_items.get(host)
                        if col0 is None or col0.row() < 0:
                            row = self.down_table.rowCount()
                            self.down_table.insertRow(row)
                            for col, value in enumerate(values):
                                sv = sort_values.get(col)
                                item = SortableTableWidgetItem(str(value), numeric=col in (2, 3), sort_value=sv)
                                item.setTextAlignment((Qt.AlignRight if col in (2, 3) else Qt.AlignLeft) | Qt.AlignVCenter)
                                item.setForeground(muted_color if col == 5 else text_color)
                                if col in (2, 3, 4):
                                    item.setFont(mono_font)
                                self.down_table.setItem(row, col, item)
                                if col == 0:
                                    self._down_host_items[host] = item
                        else:
                            row = col0.row()
                            for col, value in enumerate(values):
                                sv = sort_values.get(col)
                                item = self.down_table.item(row, col)
                                if item and hasattr(item, "set_value"):
                                    item.set_value(str(value), sort_value=sv)
                                elif item:
                                    item.setText(str(value))
                        status_col_item = self.down_table.item(row, 1)
                        if status_col_item:
                            status_str = str(data.get("last_status", "Down"))
                            if "Connected" in status_str:
                                status_col_item.setForeground(QColor(t["status_ok"]))
                            elif "No ICMP Reply" in status_str:
                                status_col_item.setForeground(QColor(t["status_warn"]))
                            else:
                                status_col_item.setForeground(QColor(t["status_err"]))
            finally:
                self.down_table.setUpdatesEnabled(True)
                self.down_table.setSortingEnabled(was_sorting)
        self.update_footer_stats()

    def update_footer_stats(self):
        if not self.host_data:
            self.footer_label.setText("No targets yet • Ready")
            self.card_fleet.set_data("0 Targets", "Awaiting start")
            self.card_reachability.set_data("100%", "0 reachable")
            self.card_latency.set_data("—", "Min / Max —")
            self.card_p95_jitter.set_data("—", "Avg jitter — ms")
            self.card_loss.set_data("0.0%", "0 dropped pkts")
            self.card_session.set_data("00:00:00", "0.0 probes/s")
            return

        total_hosts = len(self.host_data)
        dns_issue_count = sum(d.get("last_status") == "DNS Error" for d in self.host_data.values())
        monitored_hosts = total_hosts - dns_issue_count
        up_count = sum(data.get("last_status") == "Connected" for data in self.host_data.values())
        down_count = sum(self._is_down_status(d.get("last_status")) for d in self.host_data.values())
        degraded_count = sum(
            1 for host, d in self.host_data.items()
            if d.get("last_status") == "Connected" and self._is_host_degraded(d, host)
        )
        reachability_pct = round((up_count / monitored_hosts * 100), 1) if monitored_hosts else 0.0

        total_sent = sum(d["sent"] for d in self.host_data.values())
        total_recv = sum(d["received"] for d in self.host_data.values())
        overall_loss = ((total_sent - total_recv) / total_sent * 100) if total_sent else None

        latency_sum = sum(d.get("latency_sum", 0.0) for d in self.host_data.values())
        latency_cnt = sum(d.get("latency_count", 0) for d in self.host_data.values())
        if latency_cnt:
            avg_lat_str = f"{latency_sum / latency_cnt:.2f} ms"
            minima = [d["min_latency"] for d in self.host_data.values() if d.get("min_latency") is not None]
            maxima = [d["max_latency"] for d in self.host_data.values() if d.get("max_latency") is not None]
            lat_sub = f"Min {min(minima):.1f} / Max {max(maxima):.1f} ms" if minima and maxima else f"{latency_cnt} samples"
        else:
            avg_lat_str = "—"
            lat_sub = "Min / Max —"

        p95_vals = []
        jit_vals = []
        for host, d in self.host_data.items():
            cached = self._host_metrics_cache.get(host)
            if cached is not None:
                p95_v, jit_v = cached
            else:
                valid = [float(v) for v in d.get("latencies", ()) if v is not None]
                p95_v = calculate_percentile(valid, 95.0) if valid else None
                jit_v = calculate_rfc3550_jitter(valid) if valid else None
                if valid:
                    self._host_metrics_cache[host] = (p95_v, jit_v)
            if p95_v is not None:
                p95_vals.append(p95_v)
            if jit_v is not None:
                jit_vals.append(jit_v)

        p95_str = f"{max(p95_vals):.1f} ms" if p95_vals else "—"
        jit_sub = f"Avg jitter {sum(jit_vals) / len(jit_vals):.1f} ms" if jit_vals else "Avg jitter — ms"

        # Session duration & probe rate
        now = time.monotonic()
        elapsed = self._session_elapsed_secs
        if self.is_monitoring and self._session_start_ts is not None:
            elapsed = max(0.0, now - self._session_start_ts)
            self._session_elapsed_secs = elapsed
        total_checks = sum(d.get("checks", d.get("sent", 0)) for d in self.host_data.values())
        if self._last_rate_ts is not None and now - self._last_rate_ts >= 0.8:
            dt = now - self._last_rate_ts
            delta_checks = max(0, total_checks - self._last_total_checks)
            self._probe_rate_pps = delta_checks / dt if dt > 0 else 0.0
            self._last_total_checks = total_checks
            self._last_rate_ts = now
        elif self._last_rate_ts is None:
            self._last_rate_ts = now
            self._last_total_checks = total_checks

        e_secs = int(elapsed)
        hrs, rem = divmod(e_secs, 3600)
        mins, secs = divmod(rem, 60)
        elapsed_str = f"{hrs:02d}:{mins:02d}:{secs:02d}"

        if dns_issue_count > 0:
            self.card_fleet.set_data(f"{monitored_hosts} Monitored", f"{up_count} online / {dns_issue_count} DNS failures")
        elif degraded_count > 0:
            self.card_fleet.set_data(f"{total_hosts} Targets", f"{up_count} online / {degraded_count} degraded / {down_count} down")
        else:
            self.card_fleet.set_data(f"{total_hosts} Targets", f"{up_count} online / {down_count} down")
        self.card_reachability.set_data(f"{reachability_pct}%", f"{up_count} reachable")
        self.card_latency.set_data(avg_lat_str, lat_sub)
        self.card_p95_jitter.set_data(p95_str, jit_sub)
        loss_str = f"{overall_loss:.1f}%" if overall_loss is not None else "0.0%"
        self.card_loss.set_data(loss_str, f"{total_sent - total_recv} dropped packets")
        self.card_session.set_data(elapsed_str, f"{self._probe_rate_pps:.1f} probes/s • {total_checks} checks")

        no_reply = sum(
            self._is_down_status(d.get("last_status")) for d in self.host_data.values()
        )
        probe_issues = sum(
            d.get("last_status") in {"DNS Error", "Permission Denied", "Probe Error"}
            for d in self.host_data.values()
        )
        use_fping = sys.platform.startswith("linux") and fping_available()
        if use_fping:
            engine_desc = f"-p {self.effective_period_ms / 1000:g}s / -i {self.effective_send_gap_ms}ms"
            engine_lbl = "fping"
        else:
            engine_desc = f"period {self.ping_interval_seconds:g}s / timeout {self.timeout_seconds:g}s"
            engine_lbl = "Async ICMP"
        state = (
            f"{engine_lbl} Active ({engine_desc})"
            if self.is_monitoring and total_sent
            else (
                f"Starting {engine_lbl} ({engine_desc})"
                if self.is_monitoring
                else "Stopped"
            )
        )
        self.footer_label.setText(
            f"{len(self.host_data)} targets  |  ICMP loss: {overall_loss:.1f}%" if overall_loss is not None else
            f"{len(self.host_data)} targets  |  ICMP loss: n/a"
        )
        self.footer_label.setText(
            self.footer_label.text()
            + f"  |  No reply: {no_reply}  |  DNS/probe issues: {probe_issues}  |  {state}"
        )

    # ------------------------------------------------------------------ Export
    def _snapshot_host_data(self) -> dict:
        snapshot = {}
        for host, data in self.host_data.items():
            copied = dict(data)
            if "latencies" in copied:
                copied["latencies"] = list(copied["latencies"])
            if "timeline_stats" in copied:
                copied["timeline_stats"] = list(copied["timeline_stats"])
            if "log_rows" in copied:
                copied["log_rows"] = list(copied["log_rows"])
            snapshot[host] = copied
        return snapshot

    def _summary_info(self, data_snapshot):
        return build_summary_info(data_snapshot, is_monitoring=self.is_monitoring)

    def export_report_summary(self):
        if not self.host_data:
            self._msg("No Data", "No monitoring data available for export.", QMessageBox.Warning)
            return

        file_path = self._open_file_dialog(
            "Export Summary Report",
            "Text Files (*.txt);;All Files (*)",
            save=True,
            default_name=f"network_report_{time.strftime('%Y%m%d_%H%M%S')}.txt",
            default_suffix="txt",
        )
        if not file_path:
            return

        data_snapshot = self._snapshot_host_data()
        try:
            write_summary_txt(data_snapshot, file_path, is_monitoring=self.is_monitoring)
            self._msg("Success", f"Report successfully exported to:\n{file_path}")
        except Exception as e:
            self._msg("Error", f"Failed to write report:\n{str(e)}", QMessageBox.Critical)

    def export_report_xlsx(self):
        if not self.host_data:
            self._msg("No Data", "No monitoring data available for export.", QMessageBox.Warning)
            return

        try:
            import openpyxl  # noqa: F401
        except ImportError:
            self._msg(
                "XLSX Export Unavailable",
                "Install the project dependencies to enable Excel export:\n"
                "python -m pip install -r requirements_fping_linux.txt",
                QMessageBox.Warning,
            )
            return

        file_path = self._open_file_dialog(
            "Export Excel Workbook",
            "Excel Workbooks (*.xlsx);;All Files (*)",
            save=True,
            default_name=f"network_report_{time.strftime('%Y%m%d_%H%M%S')}.xlsx",
            default_suffix="xlsx",
        )
        if not file_path:
            return

        data_snapshot = self._snapshot_host_data()
        try:
            write_xlsx_report(data_snapshot, file_path, is_monitoring=self.is_monitoring)
            self._msg("Success", f"Excel workbook successfully exported to:\n{file_path}")
        except Exception as e:
            self._msg("Error", f"Failed to write Excel workbook:\n{e}", QMessageBox.Critical)

    def export_report_csv(self):
        if not self.host_data:
            self._msg("No Data", "No monitoring data available for export.", QMessageBox.Warning)
            return

        file_path = self._open_file_dialog(
            "Export CSV Report",
            "CSV Files (*.csv);;All Files (*)",
            save=True,
            default_name=f"network_report_{time.strftime('%Y%m%d_%H%M%S')}.csv",
            default_suffix="csv",
        )
        if not file_path:
            return

        data_snapshot = self._snapshot_host_data()
        try:
            write_csv_report(data_snapshot, file_path)
            self._msg("Success", f"CSV successfully exported to:\n{file_path}")
        except Exception as e:
            self._msg("Error", f"Failed to write CSV:\n{str(e)}", QMessageBox.Critical)

    def closeEvent(self, event):
        self.is_monitoring = False
        self._stop_pending = False
        self._run_id += 1
        self.timer.stop()
        if self.probe_task is not None:
            import warnings
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", RuntimeWarning)
                for sig_name, slot in (
                    ("batch_completed", self._handle_probe_batch),
                    ("completed", self._handle_probe_result),
                    ("finished", self._handle_probe_task_finished),
                ):
                    sig = getattr(self.probe_task.signals, sig_name, None)
                    if sig is not None:
                        try:
                            sig.disconnect(slot)
                        except (RuntimeError, TypeError):
                            pass
            self.probe_task.request_stop()
            self.probe_task = None
        self.probe_pool.clear()
        self.probe_pool.waitForDone(int((self.timeout_seconds + 2) * 1000))
        event.accept()


# ---------------------------------------------------------------------------
# Aliases & Main
# ---------------------------------------------------------------------------
FpingLinuxApp = PingMonitorApp


def main():
    app = QApplication(sys.argv)
    app.setApplicationName("fping Linux Enhanced")
    app.setFont(QFont("Segoe UI", 9))
    signal.signal(signal.SIGINT, lambda *_args: app.quit())

    warn_text = None
    if not sys.platform.startswith("linux"):
        warn_text = (
            "Notice: Running outside native Linux.\n\n"
            "The application will operate using the high-performance asynchronous ICMP fallback engine. "
            "For full high-rate paced ICMP telemetry, Linux with fping 5.0+ is recommended."
        )
    elif not fping_available():
        warn_text = (
            "Notice: 'fping' (v5.0+) was not found in PATH.\n\n"
            "The application will operate using the internal asynchronous ICMP fallback engine. "
            "Install fping 5.0+ ('sudo apt install fping') for hardware-paced multi-host monitoring."
        )

    window = PingMonitorApp()
    if window._start_maximized:
        window.showMaximized()
    else:
        window.show()
    window.raise_()
    window.activateWindow()
    if warn_text:
        QTimer.singleShot(
            0,
            lambda msg=warn_text: window._msg("Engine Notice", msg, QMessageBox.Information),
        )
    if window.config_warning:
        QTimer.singleShot(
            150,
            lambda warning=window.config_warning: window._msg(
                "Config Not Loaded", f"Using defaults because the config could not be loaded:\n{warning}",
                QMessageBox.Warning,
            ),
        )
    try:
        exit_code = app.exec()
    except KeyboardInterrupt:
        exit_code = 0
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
