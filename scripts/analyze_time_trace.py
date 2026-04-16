#!/usr/bin/env python3
"""Offline NTP/PTP analysis automation using tshark.

This script converts a packet capture into analysis artifacts described in
TIME_SYNC_REPORT.md.
"""

from __future__ import annotations

import argparse
import csv
import json
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


@dataclass
class AnalysisArtifacts:
    protocol_hierarchy: Path
    ntp_flows: Path
    ntp_metrics: Path
    ntp_evidence: Path
    ptp_metrics: Path | None
    ptp_evidence: Path | None
    summary_json: Path


def run_command(command: list[str], output_path: Path | None = None) -> subprocess.CompletedProcess[str]:
    """Run a shell command and optionally write stdout to a file."""
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        stderr = result.stderr.strip() or "Unknown command failure"
        raise RuntimeError(f"Command failed ({' '.join(command)}): {stderr}")

    if output_path is not None:
        output_path.write_text(result.stdout, encoding="utf-8")

    return result


def ensure_tshark() -> None:
    if shutil.which("tshark") is None:
        raise RuntimeError("tshark is not installed or not found in PATH")


def count_frames(pcap: Path, display_filter: str) -> int:
    cmd = [
        "tshark",
        "-r",
        str(pcap),
        "-Y",
        display_filter,
        "-T",
        "fields",
        "-e",
        "frame.number",
    ]
    result = run_command(cmd)
    return len([line for line in result.stdout.splitlines() if line.strip()])


def extract_tsv(pcap: Path, display_filter: str, fields: Iterable[str], output_path: Path) -> None:
    cmd = ["tshark", "-r", str(pcap), "-Y", display_filter, "-T", "fields"]
    for field in fields:
        cmd.extend(["-e", field])
    run_command(cmd, output_path=output_path)


def extract_csv(pcap: Path, display_filter: str, fields: Iterable[str], output_path: Path) -> None:
    cmd = [
        "tshark",
        "-r",
        str(pcap),
        "-Y",
        display_filter,
        "-T",
        "fields",
        "-E",
        "header=y",
        "-E",
        "separator=,",
    ]
    for field in fields:
        cmd.extend(["-e", field])

    result = run_command(cmd)
    output_path.write_text(result.stdout, encoding="utf-8")


def generate_summary(summary_path: Path, pcap: Path, include_ptp: bool) -> dict:
    ntp_packets = count_frames(pcap, "ntp")
    unauthorized_hint = count_frames(pcap, "ntp && !(udp.port==123)")

    summary = {
        "pcap": str(pcap),
        "ntp_packets": ntp_packets,
        "nonstandard_ntp_transport_packets": unauthorized_hint,
    }

    if include_ptp:
        summary["ptp_packets"] = count_frames(pcap, "ptp")

    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def validate_csv(csv_path: Path) -> int:
    with csv_path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.reader(handle)
        rows = list(reader)
    return max(0, len(rows) - 1)


def analyze_capture(pcap: Path, out_dir: Path, include_ptp: bool) -> AnalysisArtifacts:
    ensure_tshark()
    if not pcap.exists():
        raise FileNotFoundError(f"Capture not found: {pcap}")

    out_dir.mkdir(parents=True, exist_ok=True)

    protocol_hierarchy = out_dir / "protocol_hierarchy.txt"
    run_command(["tshark", "-r", str(pcap), "-q", "-z", "io,phs"], output_path=protocol_hierarchy)

    ntp_flows = out_dir / "ntp_flows.tsv"
    extract_tsv(
        pcap,
        "ntp",
        ["frame.time", "ip.src", "udp.srcport", "ip.dst", "udp.dstport"],
        ntp_flows,
    )

    ntp_metrics = out_dir / "ntp_metrics.csv"
    extract_csv(
        pcap,
        "ntp",
        [
            "frame.time_epoch",
            "ip.src",
            "ip.dst",
            "ntp.flags.li",
            "ntp.flags.mode",
            "ntp.flags.stratum",
            "ntp.rootdelay",
            "ntp.rootdispersion",
            "ntp.org",
            "ntp.rec",
            "ntp.xmt",
        ],
        ntp_metrics,
    )

    ntp_evidence = out_dir / "ntp_evidence.tsv"
    extract_tsv(
        pcap,
        "ntp",
        [
            "frame.number",
            "frame.time",
            "ip.src",
            "ip.dst",
            "ntp.flags.stratum",
            "ntp.rootdelay",
            "ntp.rootdispersion",
        ],
        ntp_evidence,
    )

    ptp_metrics = None
    ptp_evidence = None
    if include_ptp:
        ptp_metrics = out_dir / "ptp_metrics.csv"
        extract_csv(
            pcap,
            "ptp",
            [
                "frame.time_epoch",
                "ip.src",
                "ip.dst",
                "ptp.v2.messageid",
                "ptp.v2.sequencenumber",
                "ptp.v2.clockidentity",
            ],
            ptp_metrics,
        )

        ptp_evidence = out_dir / "ptp_evidence.tsv"
        extract_tsv(
            pcap,
            "ptp",
            [
                "frame.number",
                "frame.time",
                "ip.src",
                "ip.dst",
                "ptp.v2.messageid",
                "ptp.v2.sequencenumber",
            ],
            ptp_evidence,
        )

    summary_json = out_dir / "summary.json"
    summary = generate_summary(summary_json, pcap, include_ptp)

    summary["ntp_metric_rows"] = validate_csv(ntp_metrics)
    if ptp_metrics is not None:
        summary["ptp_metric_rows"] = validate_csv(ptp_metrics)
    summary_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    return AnalysisArtifacts(
        protocol_hierarchy=protocol_hierarchy,
        ntp_flows=ntp_flows,
        ntp_metrics=ntp_metrics,
        ntp_evidence=ntp_evidence,
        ptp_metrics=ptp_metrics,
        ptp_evidence=ptp_evidence,
        summary_json=summary_json,
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Offline time-sync PCAP analyzer using tshark")
    parser.add_argument("--pcap", required=True, type=Path, help="Path to .pcap/.pcapng input")
    parser.add_argument("--out", required=True, type=Path, help="Output directory")
    parser.add_argument(
        "--skip-ptp",
        action="store_true",
        help="Skip PTP extraction if capture is known to only include NTP",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    artifacts = analyze_capture(args.pcap, args.out, include_ptp=not args.skip_ptp)

    print("Analysis completed successfully.")
    print(f"- Protocol hierarchy: {artifacts.protocol_hierarchy}")
    print(f"- NTP flows:          {artifacts.ntp_flows}")
    print(f"- NTP metrics:        {artifacts.ntp_metrics}")
    print(f"- NTP evidence:       {artifacts.ntp_evidence}")
    if artifacts.ptp_metrics:
        print(f"- PTP metrics:        {artifacts.ptp_metrics}")
    if artifacts.ptp_evidence:
        print(f"- PTP evidence:       {artifacts.ptp_evidence}")
    print(f"- Summary:            {artifacts.summary_json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
