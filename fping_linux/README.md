# Ping Check Enhanced — Network Monitor

High-performance multi-host ICMP reachability and latency dashboard built with **PySide6**, native **fping 5.0+** on Linux, and a built-in dual-stack asynchronous ICMP fallback engine.

![Python](https://img.shields.io/badge/Python-3.9%2B-blue)
![PySide6](https://img.shields.io/badge/UI-PySide6-green)
![Platform](https://img.shields.io/badge/Platform-Linux-blue)

---

## Features

- **CIDR Subnet Auto-Expansion** — directly enter subnets such as `10.128.7.0/24` or `192.168.1.0/28`; the input parser automatically expands usable host addresses (filtering network/broadcast addresses) while preserving your clean CIDR string in the UI input and saved config, protected by a safety prefix threshold (`/22` - max 1022 hosts)
- **RFC 3550 Interarrival Jitter** — telemetry calculates compliant continuous network jitter in target inspection
- **Multi-host monitoring** — one fping process schedules the full target list and reports both replies and timeouts; the application imposes no host concurrency ceiling
- **DNS Issue Isolation & Multi-Check Verification** — hostnames with name resolution errors are vetted with multiple DNS lookups, isolated from the live telemetry stream and chart, and tracked in a dedicated DNS Inspector with live filtering, clipboard copy, and export
- **Live dashboard** — status, sequence, latency, packet loss, consecutive failures with in-place cell updates
- **Latency history chart** — rolling-window multi-host oscilloscope with 20 distinct high-contrast designer colours, area gradients, and glowing live pulse dots, focused on the top 20 active targets for maximum visual legibility and 60 FPS performance
- **No-reply panel** — shows targets that did not answer ICMP; a timeout does not prove the host is offline
- **High-performance table sorting** — $O(1)$ numeric sorting by column without regex parsing; clicking headers (including Packet Loss) sorts immediately without UI freezing, row shifting, or artificial ICMP latency spikes
- **Host detail dialog** — double-click a row for stats + recent timeline
- **Theme toggle** — modern dark / light mode (🌙 / ☀️) with responsive design
- **Import hosts** — load from `.txt` or `.csv` (supports 500+ host lists)
- **Config save/load** — atomically persists hosts, settings, and theme to `fping_linux_config.json`
- **Timestamped secure exports** — TXT, CSV, and XLSX exports automatically include timestamped filenames (`network_report_YYYYMMDD_HHMMSS.<ext>`) and write atomically via temporary files, with built-in CSV & Excel (`openpyxl`) formula-injection neutralization and UTF-8 BOM encoding
- **Search / filter** — live filter on the host table placed beside telemetry controls
- **Log limiting** — timeline capped at 1000 entries per host

---

## Requirements

```bash
python -m pip install -r requirements_fping_linux.txt
```

This installs **PySide6** and **openpyxl** for the desktop UI and Excel reporting.

### fping setup

Install **fping 5.0 or newer** using your Linux distribution's package manager. On non-Linux platforms or when `fping` is absent, the monitor falls back automatically to its internal dual-stack `AsyncICMPSession` engine. JSON output is used when available; fping 5.0–5.4 uses standard per-probe text output.

The app resolves hostnames concurrently before starting one `fping` process, avoiding a long serial DNS-resolution pause for large lists. Targets that do not resolve are reported as **DNS Error** rather than remaining queued. `fping` then schedules the resolved addresses in a paced round-robin loop.

---

## Quick start

```bash
python -m pip install -r requirements_fping_linux.txt
python fping_linux.py
```

1. Enter hosts (comma-separated) or click **Import List**. `IP-test.txt` and `ping_domains.txt` are supplied import samples.
2. Adjust payload size (`-b`), global send gap (`-i`), repeat period (`-p`), timeout (`-t`), and buffer window if needed.
3. Click **Start fping**.
4. Double-click a row for details; use **Export TXT / CSV / XLSX** when finished.

---

## Config file

On **Save Config**, settings are written atomically to `fping_linux_config.json` in the application directory:

```json
{
  "hosts": "8.8.8.8, 1.1.1.1, google.com",
  "packet_size": 56,
  "interval": 2.0,
  "timeout": 2.0,
  "send_gap_ms": 10,
  "history_points": 60,
  "dark_theme": true
}
```

---

## Project layout

```text
.
├── README.md
├── CODE_GRAPH.md
├── fping_linux.py          # PySide6 application, oscilloscope chart, and dialogs
├── fping_linux_core.py     # Pure-Python telemetry state & atomic TXT/CSV/XLSX exporters (zero Qt)
├── fping_linux_probes.py   # Linux fping runner, AsyncICMPSession fallback, and DNSResolver
├── fping_linux_config.json # Saved runtime settings
├── IP-test.txt             # Supplied host-list import sample
├── ping_domains.txt        # Supplied 500-host import sample
├── requirements_fping_linux.txt
└── tests/
    ├── test_fping_linux.py
    └── test_ui_verification.py
```

Run the regression tests with:

```bash
pytest tests -v
# or using unittest discovery:
python -m unittest discover -s tests
```

---

## License

Use and modify freely for personal or internal tooling. `fping` is distributed under the BSD license; follow its license terms when redistributing it.
