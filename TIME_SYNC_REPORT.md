# Wireshark-Based Offline Analysis for Time Synchronization

## Executive Summary

This document defines a **repeatable offline packet-analysis workflow** for diagnosing time synchronization quality and failures using Wireshark and TShark. It is designed for post-incident investigations, compliance evidence collection, and performance tuning in environments using NTP and/or PTP.

The report emphasizes:
- How to analyze `.pcap/.pcapng` captures without live network access.
- How to detect spoofing, asymmetric delay, stratum instability, and offset drift.
- How to produce defensible findings with packet-level evidence.

---

## Scope and Objectives

### In Scope
- Offline analysis of captures containing NTP (UDP/123) and optional PTP (UDP/319/320) traffic.
- Client/server quality assessment (offset, delay, jitter, source stability).
- Security anomaly detection from packet evidence.

### Out of Scope
- Real-time packet capture strategy.
- Hardware timestamp calibration procedures.
- Full SIEM integration implementation.

---

## Automation and GUI Launcher

This repository includes automation to run the workflow quickly:

- CLI analyzer: `scripts/analyze_time_trace.py`
- Desktop GUI launcher: `gui/time_trace_gui.py`

### CLI Usage

```bash
python3 scripts/analyze_time_trace.py \
  --pcap incident_capture.pcapng \
  --out analysis_output
```

Optional flag:

```bash
--skip-ptp
```

### GUI Usage

```bash
python3 gui/time_trace_gui.py
```

The GUI lets you:
1. Load a `.pcap/.pcapng` trace.
2. Choose output directory.
3. Toggle PTP extraction.
4. Start analysis and review run log/output paths.

---

## Evidence Handling Standard (Chain of Custody)

1. Store original capture as read-only evidence.
2. Compute and record checksum (SHA-256) before analysis.
3. Perform analysis on a working copy.
4. Record tool versions (`wireshark -v`, `tshark -v`) in final report.
5. Export analysis artifacts (CSV, filtered PCAPs, screenshots) with timestamps.

### Example Evidence Commands

```bash
# Hash original evidence
sha256sum incident_capture.pcapng

# Confirm parser versions
wireshark -v
tshark -v
```

---

## Analysis Workflow (Offline)

## Step 1: Identify Time Protocol Traffic

### Wireshark Display Filters
- NTP only:
  ```
  ntp
  ```
- NTP over standard port:
  ```
  udp.port == 123
  ```
- PTP event/general messages:
  ```
  udp.port == 319 || udp.port == 320
  ```

### TShark Protocol Counts

```bash
tshark -r incident_capture.pcapng -q -z io,phs
```

Use this first to confirm that time protocols are materially present before deeper parsing.

## Step 2: Build Endpoint and Direction Map

Goal: determine who is client vs. server and whether unexpected servers exist.

```bash
tshark -r incident_capture.pcapng -Y "ntp" -T fields \
  -e frame.time -e ip.src -e udp.srcport -e ip.dst -e udp.dstport \
  > ntp_flows.tsv
```

What to look for:
- Unknown NTP servers.
- Clients sending to internet sources when policy requires internal sources.
- Single-source dependency (lack of source diversity).

## Step 3: Extract Time Quality Fields

### NTP Key Fields

```bash
tshark -r incident_capture.pcapng -Y "ntp" -T fields \
  -E header=y -E separator=, \
  -e frame.time_epoch \
  -e ip.src -e ip.dst \
  -e ntp.flags.li -e ntp.flags.mode -e ntp.flags.stratum \
  -e ntp.rootdelay -e ntp.rootdispersion \
  -e ntp.org -e ntp.rec -e ntp.xmt \
  > ntp_metrics.csv
```

Interpretation guidance:
- **Stratum spikes** may indicate source instability or failover churn.
- **High root dispersion** can indicate poor upstream quality.
- **Inconsistent originate/receive/transmit progression** can suggest malformed or replayed packets.

### Optional: PTP Key Fields

```bash
tshark -r incident_capture.pcapng -Y "ptp" -T fields \
  -E header=y -E separator=, \
  -e frame.time_epoch -e ip.src -e ip.dst \
  -e ptp.v2.messageid -e ptp.v2.sequencenumber \
  -e ptp.v2.clockidentity \
  > ptp_metrics.csv
```

## Step 4: Visualize Timing Behavior

In Wireshark:
- Use **Statistics → I/O Graphs**.
- Plot NTP packets/sec and (if decoded) delay/dispersion-related indicators.
- Overlay packet bursts with known incident time windows.

Recommended graph filters:
- `ntp`
- `ntp.flags.stratum >= 4`
- `ip.addr == <suspect_server_ip>`

## Step 5: Detect Security and Integrity Anomalies

### Indicators of Possible NTP Abuse
- Large, sudden stratum changes from trusted source IPs.
- Unexpected source IPs replying as servers.
- KoD (Kiss-o'-Death) patterns from unusual infrastructure.
- Delay asymmetry patterns inconsistent with topology expectations.

### Useful Filters
- Responses from unauthorized servers:
  ```
  ntp && ip.src == <unapproved_server_ip>
  ```
- Suspicious concentration during incident window:
  ```
  ntp && frame.time >= "2026-04-15 10:00:00" && frame.time <= "2026-04-15 10:30:00"
  ```

## Step 6: Summarize Findings in an Evidence Table

Use this template for each affected host:

| Host | Expected Sources | Observed Sources | Max Observed Dispersion | Stratum Range | Anomaly | Severity |
|---|---|---|---:|---|---|---|
| app-node-01 | ntp-a, ntp-b, ntp-c | ntp-a, 203.0.113.8 | 0.450 | 2-7 | Unapproved source + stratum spike | High |

---

## Detection Rules You Can Operationalize

1. Alert when any client sends NTP to non-allowlisted servers.
2. Alert when stratum changes by >2 within short windows.
3. Alert when root dispersion remains above baseline threshold for >N minutes.
4. Alert when a host has fewer than 3 healthy sources over sustained periods.

---

## Deliverables Checklist (Offline Analysis Package)

- [ ] Original PCAP hash and metadata.
- [ ] Filtered protocol-specific extraction files (`ntp_metrics.csv`, `ptp_metrics.csv`).
- [ ] Endpoint communication map (`ntp_flows.tsv`).
- [ ] Wireshark screenshots of critical packet evidence/graphs.
- [ ] Executive incident summary and host-level evidence table.
- [ ] Remediation recommendations with owner and due date.

---

## Example Final Conclusions (Template)

- Time instability originated at `<source>` during `<window>` based on repeated stratum fluctuation and elevated root dispersion from packets `<frame ranges>`.
- `<x>` hosts queried non-approved server `<ip>`, violating time source policy.
- No packet evidence of PTP sequence disorder was observed during the incident window.
- Recommended remediation: enforce NTP egress allowlist, add source diversity, and baseline dispersion alerts.

---

## 30-60-90 Day Improvement Plan

### 30 Days
- Standardize offline runbook and evidence template.
- Train responders on Wireshark and TShark extraction workflow.

### 60 Days
- Automate CSV extraction and anomaly scoring in CI-style forensic pipeline.
- Add policy checks for unauthorized NTP destinations.

### 90 Days
- Correlate packet-derived findings with auth/log/SIEM events.
- Run quarterly tabletop: simulated time skew and spoofed source response.

---

## Appendix: Quick Command Pack

```bash
# 1) Protocol hierarchy snapshot
tshark -r incident_capture.pcapng -q -z io,phs

# 2) NTP stream extraction
tshark -r incident_capture.pcapng -Y "ntp" -T fields \
  -e frame.number -e frame.time -e ip.src -e ip.dst \
  -e ntp.flags.stratum -e ntp.rootdelay -e ntp.rootdispersion \
  > ntp_evidence.tsv

# 3) PTP stream extraction (if present)
tshark -r incident_capture.pcapng -Y "ptp" -T fields \
  -e frame.number -e frame.time -e ip.src -e ip.dst \
  -e ptp.v2.messageid -e ptp.v2.sequencenumber \
  > ptp_evidence.tsv
```

---

## Conclusion

A Wireshark-based offline method provides high-confidence, packet-level proof for time-sync investigations. By standardizing extraction, anomaly checks, and evidence reporting, teams can move from ad hoc troubleshooting to defensible, repeatable incident analysis.
