"""End-to-end checks for each input mode: active scan, passive capture, and
demo. Each test runs the real main command with only external network/nmap
calls replaced, then checks that JSON, HTML, and history agree on key fields.
"""

import json
import sys

from ot_recon import main as main_module
from ot_recon.core import engine as engine_module
from ot_recon.core import history as history_module
from ot_recon.core import fingerprinter
from tests.test_passive import (
    _enip_list_identity, _udp_frame, _write_pcap,
)


def test_active_scan_writes_matching_json_html_and_history(tmp_path, monkeypatch):
    output = tmp_path / "output"
    monkeypatch.setattr(engine_module, "OUTPUT_DIR", output)
    monkeypatch.setattr(history_module, "HISTORY_DIR", output / "history")
    monkeypatch.setattr(engine_module, "clear_artifacts", lambda: None)
    monkeypatch.setattr(engine_module, "get_nmap_version", lambda: "7.94")
    monkeypatch.setattr(engine_module, "discover_hosts", lambda *a, **k: ["10.0.0.1"])
    monkeypatch.setattr(engine_module, "scan_live_hosts", lambda *a, **k: None)
    monkeypatch.setattr(engine_module, "parse_results", lambda: [
        {"ip": "10.0.0.1", "ports": [
            {"port": 102, "state": "open", "service": "iso-tsap"},
        ]},
    ])
    monkeypatch.setattr(fingerprinter, "_run_probe", lambda *a, **k: "SIMATIC\nModule: Test PLC\nVersion: 1.2")
    monkeypatch.setattr(fingerprinter.s7, "query_s7_info", lambda *a, **k: {})
    monkeypatch.setattr(sys, "argv", [
        "ot-recon", "scan", "10.0.0.1", "--format", "all",
    ])

    main_module.main()

    json_files = list(output.glob("report_*.json"))
    html_files = list(output.glob("report_*.html"))
    snapshots = history_module.list_snapshots(history_dir=output / "history")
    assert len(json_files) == 1
    assert set(html_files) == {json_files[0].with_suffix(ext) for ext in (".html", ".executive.html")}
    assert len(snapshots) == 1

    payload = json.loads(json_files[0].read_text(encoding="utf-8"))
    snapshot = history_module.load_snapshot(snapshots[0])
    html = json_files[0].with_suffix(".html").read_text(encoding="utf-8")
    brief = json_files[0].with_suffix(".executive.html").read_text(encoding="utf-8")
    assert "Executive brief" in brief and "10.0.0.1" not in brief

    host = payload["hosts"][0]
    assert host["ip"] == "10.0.0.1"
    assert host["identity_evidence"]["firmware"][0]["source"] == "s7-info"
    assert snapshot["hosts"][0]["identity_evidence"] == host["identity_evidence"]
    assert "Identity provenance" in html
    assert host["risk_severity"] in ("Critical", "High")
    assert host["risks"]
    assert "10.0.0.1" in html and "Asset Inventory" in html
    assert snapshot["schema_version"] == history_module.SCHEMA_VERSION
    assert snapshot["hosts"][0]["ip"] == host["ip"]
    assert snapshot["hosts"][0]["risk_severity"] == host["risk_severity"]
    assert snapshot["hosts"][0]["risks"] == host["risks"]


def test_passive_capture_writes_matching_json_html_and_history(tmp_path, monkeypatch):
    output = tmp_path / "output"
    capture = _write_pcap(
        tmp_path / "plant.pcap",
        [_udp_frame("192.168.10.5", "192.168.10.1", 44818, 52000, _enip_list_identity(name))
         for name in (b"1756-L61", b"1756-L62")],
    )
    with capture.open("ab") as stream:
        stream.write(b"partial")
    monkeypatch.setattr(engine_module, "OUTPUT_DIR", output)
    monkeypatch.setattr(history_module, "HISTORY_DIR", output / "history")
    monkeypatch.setattr(sys, "argv", [
        "ot-recon", "passive", "--pcap", str(capture), "--format", "all",
    ])

    main_module.main()

    json_files = list(output.glob("report_*.json"))
    html_files = list(output.glob("report_*.html"))
    snapshots = history_module.list_snapshots(history_dir=output / "history")
    assert len(json_files) == 1
    assert set(html_files) == {json_files[0].with_suffix(ext) for ext in (".html", ".executive.html")}
    assert len(snapshots) == 1

    payload = json.loads(json_files[0].read_text(encoding="utf-8"))
    snapshot = history_module.load_snapshot(snapshots[0])
    html = json_files[0].with_suffix(".html").read_text(encoding="utf-8")
    brief = json_files[0].with_suffix(".executive.html").read_text(encoding="utf-8")
    assert "Passive observation" in brief and "192.168.10.5" not in brief

    host = payload["hosts"][0]
    assert host["ip"] == "192.168.10.5"
    assert host["identity_conflicts"]["model"] == ["1756-L61", "1756-L62"]
    assert snapshot["hosts"][0]["protocol_evidence"] == host["protocol_evidence"]
    assert host["protocol_evidence"]["CIP"]["counts"]["conflicting"] == 1
    assert payload["scan"]["coverage"]["protocol_counts"]["CIP"]["observed"] == 2
    assert "CIP identity evidence" in html and "product_code=48" in html
    assert snapshot["hosts"][0]["identity_conflicts"] == host["identity_conflicts"]
    assert any("Conflicting model" in gap for gap in host["coverage"]["gaps"])
    assert "Identity conflict for model" in html
    assert host["risks"]
    assert payload["scan"]["mode"] == "passive"
    assert snapshot["scan"]["mode"] == "passive"
    assert snapshot["scan"]["target"] == str(capture)
    quality = snapshot["scan"]["passive"]["quality"]
    assert quality == payload["scan"]["passive"]["quality"]
    assert quality["decoded"] == 2 and quality["short_records"] == 1
    assert "Capture quality" in html and "Incomplete final records" in html
    assert "Recorded communications" in html and "0 directional service rows" in html
    assert snapshot["communication_count"] == 0
    assert snapshot["scan"]["passive"]["communications"] == payload["scan"]["passive"]["communications"]
    assert "Offline capture analysis" in html and "ping sweep" not in html
    diff = history_module.compare_snapshots(snapshot, snapshot)
    assert any("Incomplete final records" in reason for reason in diff["limitations"])
    assert snapshot["schema_version"] == history_module.SCHEMA_VERSION
    assert snapshot["hosts"][0]["ip"] == host["ip"]
    assert snapshot["hosts"][0]["risk_severity"] == host["risk_severity"]
    assert "192.168.10.5" in html and "Asset Inventory" in html


def test_demo_writes_report_with_risk_findings(tmp_path, monkeypatch):
    out = tmp_path / "demo.html"
    monkeypatch.setattr(sys, "argv", ["ot-recon", "demo", "--out", str(out)])

    main_module.main()

    html = out.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in html
    assert "10.10.40.10" in html and "Asset Inventory" in html
    # The S7-300 demo host reports REMOTE RUN and Level 1, so new risk
    # findings for those states must show up in the report.
    assert "keyswitch allows remote programming" in html
    assert "protection Level 1" in html
