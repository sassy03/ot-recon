"""
scripts/generate_demo_report.py
Generates a comprehensive demonstration HTML report showcasing all OT-Recon
capabilities: Purdue ISA-95 model, IEC 62443 evidence alignment, visual chassis
rack layout, native protocol deep inspection (CIP, S7comm, Modbus MEI), and
operational risk alerts.

The report data and rendering live in ot_recon/core/demo.py; this script is
kept as a standalone convenience wrapper.
"""

import os
import sys

# Ensure project root is on sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from ot_recon.core.demo import generate_demo_report


def main():
    report_path, hosts, scan_ctx = generate_demo_report()
    report_path = os.path.abspath(report_path)

    print("[*] Generating industrial reconnaissance dataset with full capabilities...")
    print(f"[*] Assessed {len(hosts)} industrial assets across Purdue Levels 1, 2, and 3.")
    for h in hosts:
        print(f"    - {h['ip']} ({h.get('type')}) -> Host triage: {h.get('risk_score')}/100, Sev: {h.get('risk_severity')}")

    print(f"[*] Rendering HTML report to: {report_path}")
    print(f"[+] Demonstration report successfully written: {report_path}")
    print(f"[+] File size: {os.path.getsize(report_path):,} bytes")


if __name__ == "__main__":
    main()
