"""Offline tests for joining monitoring exports to previously scoped hosts."""
import csv
import hashlib
import json
from unittest.mock import Mock

import pytest

from ot_recon import main
from ot_recon.core import coverage, engine, history, jobs, risk, snmp_inventory

IP = "10.0.0.1"
ROW = {"ip": IP, "observed_at": "2026-05-02T09:30:00+02:00",
       "sysName": "Example", "sysObjectID": ".1.3.6.1", "sysUpTime": 0,
       "sysDescr": "<img src=x>Example"}


@pytest.fixture
def source(tmp_path):
    path = tmp_path / "SNMP export.json"
    path.write_text(json.dumps([ROW, dict(ROW, ip="10.0.0.2", sysName="Outside")]))
    return path


@pytest.mark.parametrize("rows", [
    [], [ROW, ROW], [dict(ROW, community="DO-NOT-LOG")], [dict(ROW, sysLocation="DO-NOT-LOG")],
    [dict(ROW, ip="hostname")], [dict(ROW, sysUpTime=True)], [dict(ROW, sysUpTime=2**32)],
    [dict(ROW, sysName="a\nb")], [dict(ROW, observed_at="2026-05-02")],
    [dict(ROW, sysObjectID="9.99")], [{"ip": IP, "observed_at": ROW["observed_at"]}],
])
def test_reject_ambiguous_sensitive_or_invalid_data(rows, source):
    source.write_text(json.dumps(rows))
    with pytest.raises(ValueError) as exc:
        snmp_inventory.load(source)
    assert "DO-NOT-LOG" not in str(exc.value)


def test_duplicate_key_and_bounded_input(source, monkeypatch):
    source.write_text('[{"sysName":"a","sysName":"b"}]')
    with pytest.raises(ValueError, match="duplicate key"):
        snmp_inventory.load(source)
    monkeypatch.setattr(snmp_inventory, "MAX_BYTES", 10)
    with pytest.raises(ValueError, match="exceeds"):
        snmp_inventory.load(source)


def test_import_preserves_identity_and_coverage(source):
    data = [{"ip": IP, "model": "Existing", "vendor": None, "ports": []}]
    before = coverage.build_host_coverage(data[0])
    summary = snmp_inventory.attach(data, snmp_inventory.load(source))
    assert summary == {"records": 2, "matched_hosts": 1,
                       "sha256": hashlib.sha256(source.read_bytes()).hexdigest()}
    assert len(data) == 1 and data[0]["model"] == "Existing" and not data[0]["vendor"]
    assert data[0]["ports"] == []
    assert coverage.build_host_coverage(data[0])["status"] == before["status"]
    row, = data[0]["protocol_evidence"]["SNMP"]["observations"]
    assert row["first_seen"] == "2026-05-02T07:30:00+00:00"
    assert row["fields"]["sysUpTime"] == 0 and row["fields"]["sysObjectID"] == "1.3.6.1"
    assert row["source"] == "import:snmp-monitor"


@pytest.mark.parametrize("port,state,review", [(161, "open", 1), (162, "open", 0), (161, "filtered", 0)])
def test_service_label_cannot_prove_access(port, state, review):
    host = {"ip": IP, "ot_ports": [{"port": port, "protocol": "SNMP", "state": state}]}
    risk.assess_risk([host])
    assert host["score_explanation"]["review_count"] == review
    assert host["risk_score"] == 0
    if review:
        old = {"finding": "SNMP open (potential info disclosure, check for default community strings)"}
        assert history._finding_key(old) == history._finding_key(host["risks"][0])


@pytest.fixture
def scan(tmp_path, monkeypatch, source):
    output = tmp_path / "out"
    monkeypatch.setattr(engine, "OUTPUT_DIR", output)
    monkeypatch.setattr(history, "HISTORY_DIR", output / "history")
    monkeypatch.setattr(engine, "get_local_ips", lambda: set())
    monkeypatch.setattr(engine, "clear_artifacts", lambda: None)
    monkeypatch.setattr(engine, "get_nmap_version", lambda: "mock")
    monkeypatch.setattr(engine, "discover_hosts", Mock(return_value=[IP]))
    monkeypatch.setattr(engine, "scan_live_hosts", Mock())
    monkeypatch.setattr(engine, "parse_results", lambda: [{"ip": IP, "ports": []},
                                                          {"ip": "10.0.0.2", "ports": []}])
    monkeypatch.setattr(engine, "fingerprint", lambda data, *args, **kwargs: data)
    monkeypatch.setattr(engine.runner, "run", Mock(side_effect=AssertionError("unmocked subprocess")))
    return main.build_parser().parse_args(["scan", IP, "--snmp-inventory", str(source), "--format", "all"])


def test_scan_scope_audit_and_exports(scan, source):
    result = engine.scan_job(scan, jobs.Job("scan"))
    host, = result.data["hosts"]
    assert host["ip"] == IP and not host["risks"]
    assert "Outside" not in json.dumps(result.data)
    assert result.data["scan"]["snmp_inventory"]["matched_hosts"] == 1
    assert not engine.scan_live_hosts.call_args.kwargs["udp"]
    assert not engine.runner.run.called
    output = engine.OUTPUT_DIR
    report = next(output.glob("report_*.json"))
    recorded = json.loads(report.read_text())
    snapshot = history.load_snapshot(history.list_snapshots()[-1])
    assert snapshot["hosts"][0]["protocol_evidence"] == recorded["hosts"][0]["protocol_evidence"]
    with next(output.glob("report_*.csv")).open() as stream:
        row, = csv.DictReader(stream)
    assert json.loads(row["protocol_evidence"]) == host["protocol_evidence"]
    html = report.with_suffix(".html").read_text(encoding="utf8")
    brief = report.with_suffix(".executive.html").read_text(encoding="utf8")
    assert "Imported IP match" not in brief and "img src=x" not in brief
    assert "Imported IP match" in html and "&lt;img src=x&gt;" in html
    audit = engine.Path(result.data["scan"]["audit_log"]).read_text()
    assert "snmp_inventory_import" in audit and "sysDescr" not in audit


def test_dry_run_and_refusal_precede_discovery(scan, source):
    source.unlink()
    scan.dry_run = True
    result = engine.scan_job(scan, jobs.Job("scan"))
    assert "SNMP monitoring inventory" in result.data["plan"]
    scan.dry_run = False
    with pytest.raises(engine.EngineError, match="readable local file"):
        engine.scan_job(scan, jobs.Job("scan"))
    engine.discover_hosts.assert_not_called()
