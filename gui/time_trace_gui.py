#!/usr/bin/env python3
"""Simple GUI for loading a trace and launching offline time analysis."""

from __future__ import annotations

import subprocess
import sys
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk


REPO_ROOT = Path(__file__).resolve().parents[1]
ANALYZER_SCRIPT = REPO_ROOT / "scripts" / "analyze_time_trace.py"


class AnalyzerGUI:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Time Trace Offline Analyzer")
        self.root.geometry("860x540")

        self.pcap_var = tk.StringVar()
        self.out_var = tk.StringVar(value=str(REPO_ROOT / "analysis_output"))
        self.include_ptp_var = tk.BooleanVar(value=True)

        self._build_layout()

    def _build_layout(self) -> None:
        frame = ttk.Frame(self.root, padding=12)
        frame.pack(fill="both", expand=True)

        ttk.Label(frame, text="Trace File (.pcap/.pcapng):").grid(row=0, column=0, sticky="w")
        ttk.Entry(frame, textvariable=self.pcap_var, width=90).grid(row=1, column=0, sticky="ew", padx=(0, 8))
        ttk.Button(frame, text="Browse", command=self._browse_pcap).grid(row=1, column=1, sticky="ew")

        ttk.Label(frame, text="Output Directory:").grid(row=2, column=0, sticky="w", pady=(12, 0))
        ttk.Entry(frame, textvariable=self.out_var, width=90).grid(row=3, column=0, sticky="ew", padx=(0, 8))
        ttk.Button(frame, text="Browse", command=self._browse_out).grid(row=3, column=1, sticky="ew")

        ttk.Checkbutton(
            frame,
            text="Include PTP extraction",
            variable=self.include_ptp_var,
        ).grid(row=4, column=0, sticky="w", pady=(12, 0))

        ttk.Button(frame, text="Start Analysis", command=self._start_analysis).grid(
            row=5,
            column=0,
            sticky="w",
            pady=(12, 0),
        )

        ttk.Label(frame, text="Analysis Log:").grid(row=6, column=0, sticky="w", pady=(14, 0))

        self.log = tk.Text(frame, height=20, wrap="word")
        self.log.grid(row=7, column=0, columnspan=2, sticky="nsew", pady=(4, 0))

        scrollbar = ttk.Scrollbar(frame, orient="vertical", command=self.log.yview)
        scrollbar.grid(row=7, column=2, sticky="ns")
        self.log.configure(yscrollcommand=scrollbar.set)

        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(7, weight=1)

    def _browse_pcap(self) -> None:
        selected = filedialog.askopenfilename(
            title="Select packet capture",
            filetypes=[("Packet capture", "*.pcap *.pcapng"), ("All files", "*.*")],
        )
        if selected:
            self.pcap_var.set(selected)

    def _browse_out(self) -> None:
        selected = filedialog.askdirectory(title="Select output directory")
        if selected:
            self.out_var.set(selected)

    def _append_log(self, text: str) -> None:
        self.log.insert("end", text + "\n")
        self.log.see("end")
        self.root.update_idletasks()

    def _start_analysis(self) -> None:
        pcap = Path(self.pcap_var.get().strip())
        out_dir = Path(self.out_var.get().strip())

        if not pcap.exists():
            messagebox.showerror("Missing trace", "Please select a valid .pcap/.pcapng file.")
            return

        command = [
            sys.executable,
            str(ANALYZER_SCRIPT),
            "--pcap",
            str(pcap),
            "--out",
            str(out_dir),
        ]

        if not self.include_ptp_var.get():
            command.append("--skip-ptp")

        self._append_log(f"Running: {' '.join(command)}")

        process = subprocess.run(command, capture_output=True, text=True)
        if process.stdout.strip():
            self._append_log(process.stdout.strip())
        if process.stderr.strip():
            self._append_log(process.stderr.strip())

        if process.returncode == 0:
            self._append_log("✅ Analysis completed.")
            messagebox.showinfo("Done", f"Analysis finished. Outputs are in:\n{out_dir}")
        else:
            self._append_log("❌ Analysis failed.")
            messagebox.showerror(
                "Analysis failed",
                "The analyzer returned a non-zero exit code. Check the log output.",
            )


def main() -> int:
    if not ANALYZER_SCRIPT.exists():
        print(f"Analyzer script not found: {ANALYZER_SCRIPT}")
        return 1

    root = tk.Tk()
    AnalyzerGUI(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
