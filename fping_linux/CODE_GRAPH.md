# Code Graph — fping_linux

> High-performance asynchronous `fping` ICMP reachability engine, pure-Python telemetry/reporting core, and PySide6 NOC console.

---

## 1. System Architecture & Topology

```mermaid
flowchart TD
    subgraph Application Entry & Shell
        APP["fping_linux.py (PingMonitorApp: QMainWindow)"]
        CONF["fping_linux_config.json (Engine Configuration)"]
        CORE["fping_linux_core.py (Zero-Qt Telemetry State & CSV/XLSX/TXT Exports)"]
        PROBES["fping_linux_probes.py (fping Runner, AsyncICMPSession & DNSResolver)"]
    end

    subgraph Sidebar Cockpit
        HUD["MetricCard (Vitals Matrix HUD)"]
        FLEET["Target Fleet Console (Preset Chips, Host Input, Import)"]
        PARAMS["Engine Timing & Buffer (SpinBoxes, Intervals)"]
        CTA["Start/Stop Engine Trigger (QPushButton#primaryBtn)"]
        EXPORT["Reports & Storage (CSV, XLSX, TXT, Clear)"]
    end

    subgraph Telemetry Views
        STREAM["Telemetry Matrix Stream (Active Hosts QTableWidget)"]
        INCIDENT["Incident Monitor (down_table QTableWidget)"]
        CHART["LatencyChart (Custom QPainter Oscilloscope)"]
    end

    subgraph Background Concurrency
        TASK["ProbeTask (QRunnable + ProbeSignals)"]
        ENGINE["ProbeEngine (Asyncio Orchestrator)"]
        FPING["fping 5.0+ Subprocess / AsyncICMPSession Fallback"]
    end

    subgraph Specialized Dialogs
        DETAIL["HostDetailDialog (Lifetime Stats, RFC 3550 Jitter & Timeline)"]
        DNS_DLG["DNSIssuesDialog (Isolated DNS Failures Inspector)"]
    end

    APP --> CONF
    APP --> CORE
    APP --> PROBES
    APP --> HUD & FLEET & PARAMS & CTA & EXPORT
    APP --> STREAM & INCIDENT & CHART
    APP --> DETAIL & DNS_DLG
    CTA -->|Starts / Stops| TASK
    TASK --> ENGINE
    ENGINE --> FPING
    FPING -->>|Batched ProbeResult| TASK
    TASK -->>|batch_completed / finished| APP
    APP -->|record_probe_result| CORE
    APP -->|Repaints & Updates Rows| STREAM & INCIDENT & CHART & HUD
```

---

## 2. Class & Symbol Dictionary

| Class / Symbol | File | Role & Key Responsibilities |
| :--- | :--- | :--- |
| `PingMonitorApp` (`FpingLinuxApp`) | `fping_linux.py` | Main PySide6 window, live table/chart/incident coordination, atomic config I/O, host import |
| `LatencyChart` | `fping_linux.py` | 20-host `QPainter` oscilloscope with stable per-host colors, `0.0ms` support, and `None` drop ticks |
| `MetricCard` | `fping_linux.py` | Cockpit KPI card (Monitored Targets, Reachability %, Average RTT, Global ICMP Loss) |
| `HostDetailDialog` | `fping_linux.py` | Per-target live inspector (lifetime min/max/avg, RFC 3550 jitter, dynamic down banner, last-50 log) |
| `DNSIssuesDialog` | `fping_linux.py` | Unresolved hostname inspector with live search, clipboard copy, and sanitized CSV/TXT export |
| `SortableTableWidgetItem` | `fping_linux.py` | Numeric-aware `QTableWidgetItem` storing `Qt.UserRole` sort keys prior to display updates |
| `create_host_record` / `record_probe_result` | `fping_linux_core.py` | Zero-Qt per-host state validation, `None` loss sentinel recording, and DNS/down timestamps |
| `export_summary_txt` / `export_report_csv` / `export_report_xlsx` | `fping_linux_core.py` | Atomic report writers with CSV/XLSX formula-injection neutralization and Excel row-cap protection |
| `ProbeEngine` / `ProbeTask` | `fping_linux_probes.py` | Cancellable asyncio `fping -l` runner with bounded `stderr` drain, DNS recovery, and `QRunnable` bridge |
| `AsyncICMPSession` | `fping_linux_probes.py` | Multiplexed dual-stack IPv4/IPv6 raw & datagram ICMP fallback with payload token verification |
| `DNSResolver` | `fping_linux_probes.py` | Dual-stack async DNS resolver with bounded stale-cache grace, negative caching, and stop-event cancellation |

---

## 3. Execution & Signal Flow

```mermaid
sequenceDiagram
    participant User
    participant UI as PingMonitorApp
    participant Task as ProbeTask / ProbeEngine
    participant Backend as fping -l / AsyncICMPSession
    participant Core as fping_linux_core

    User->>UI: Configure Params & Click [▶ Start fping]
    UI->>UI: normalize_targets(), disable inputs & preset chips
    UI->>Task: QThreadPool.start(ProbeTask(..., emit_individual=False))
    Task->>Task: DNSResolver.pre_resolve_all(stop_event)
    Task->>Backend: Spawn fping -l -e (or AsyncICMPSession)
    loop Batched Telemetry (50ms flusher)
        Backend-->>Task: Echo Reply / Timeout / Unreachable
        Task-->>UI: signals.batch_completed(run_id, batch)
        UI->>Core: record_probe_result(data, result)
        UI->>UI: update_row() (preserving active search filter)
    end
    loop 1s Dashboard Timer
        UI->>UI: Sort table, sync down_table (sorting paused), repaint LatencyChart & KPIs
    end
    User->>UI: Click [■ Stop fping]
    UI->>Task: request_stop() (cancels DNS, recovery tasks, & fping)
    Task-->>UI: signals.finished(run_id)
    UI->>UI: Re-enable controls & atomic export buttons
```

---

## 4. Blast Radius Matrix

| Component | Upstream Caller | Downstream Affected | Test Suite |
| :--- | :--- | :--- | :--- |
| `fping_linux_core.py` | `PingMonitorApp`, headless scripts | Telemetry math, `latencies` (`None` loss), TXT/CSV/XLSX exports | `pytest fping_linux/tests/test_fping_linux.py` |
| `fping_linux_probes.py` | `PingMonitorApp.toggle_monitoring()` | `normalize_targets`, `DNSResolver`, `fping` CLI, `AsyncICMPSession` | `pytest fping_linux/tests/test_fping_linux.py` |
| `fping_linux.py` | Desktop user / CLI launch | Tables, `LatencyChart`, dialogs, CSV/TXT import, JSON config | `pytest fping_linux/tests/test_ui_verification.py` |
