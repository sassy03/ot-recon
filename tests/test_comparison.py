"""Evidence-aware comparisons use saved metadata, never live transports."""

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from ot_recon import main
from ot_recon.core import alerting, drift, engine, history, jobs, reporter, report_html


IP = "10.0.0.1"
PORT = {"port": 502, "transport": "tcp", "state": "open"}
RISK = {"finding": "Example finding", "severity": "High"}
ACTIVE = {"target": "10.0.0.0/24", "tcp_ports": "80,502", "udp_scanned": False}
PASSIVE = {"mode": "passive", "target": "sample.pcap"}


def snapshot(scan=ACTIVE, **fields):
    host = {"ip": IP, "coverage": {"status": "full"}, "firmware": "1.0",
            "ot_ports": [PORT], "risks": [RISK]}
    host.update(fields)
    return {"scan": scan, "hosts": [host]}


def test_legacy_api_keeps_exact_shape():
    old, new = snapshot(), snapshot(ot_ports=[], risks=[])
    assert history.diff_snapshots(old["hosts"], new["hosts"]) == {
        "new_hosts": [], "removed_hosts": [], "host_changes": {
            IP: {"closed_ports": [(502, "tcp")], "resolved_findings": [RISK]}}}


@pytest.mark.parametrize("scan", [PASSIVE, dict(ACTIVE, tcp_ports="80"),
                                  dict(ACTIVE, deep_inspection=True), {}])
def test_incomplete_comparison(scan):
    diff = history.compare_snapshots(snapshot(), snapshot(scan, ot_ports=[], risks=[], firmware=None))
    assert diff["limitations"]
    change = diff["host_changes"][IP]
    assert change["unassessed_ports"] == [(502, "tcp")]
    assert change["unverified_findings"] == [RISK]
    assert change["identity_unavailable"] == ["firmware"]
    assert not {"closed_ports", "resolved_findings", "firmware_change"} & change.keys()


def test_partial_coverage_and_filtered_port():
    new = snapshot(coverage={"status": "partial"}, ot_ports=[dict(PORT, state="filtered")], risks=[])
    change = history.compare_snapshots(snapshot(), new)["host_changes"][IP]
    assert change["unverified_findings"] == [RISK]
    assert change["unassessed_ports"] == [(502, "tcp")]


def test_comparable_active_runs():
    change = history.compare_snapshots(snapshot(), snapshot(firmware="2.0", risks=[]))["host_changes"][IP]
    assert change["firmware_change"] == ("1.0", "2.0")
    assert change["resolved_findings"] == [RISK]


def test_missing_in_passive_capture():
    diff = history.compare_snapshots(snapshot(PASSIVE), {"scan": PASSIVE, "hosts": []})
    assert diff["unobserved_hosts"] == [IP]
    assert not diff["removed_hosts"]


def test_active_absence_is_not_explicit_closure():
    change = history.compare_snapshots(snapshot(), snapshot(ot_ports=[]))["host_changes"][IP]
    assert change["no_longer_open"] == [(502, "tcp")]
    assert "closed_ports" not in change


def test_udp_requires_assessment_even_when_in_plan():
    scan = dict(ACTIVE, udp_ports="500-510")
    old = snapshot(scan, ot_ports=[dict(PORT, transport="udp")])
    change = history.compare_snapshots(old, snapshot(scan, ot_ports=[]))["host_changes"][IP]
    assert change["unassessed_ports"] == [(502, "udp")]


def test_newly_available_identity_is_not_a_replacement():
    diff = history.compare_snapshots(snapshot(firmware="Unknown"), snapshot())
    assert diff["host_changes"][IP] == {"identity_observed": {"firmware": "1.0"}}


def test_visibility_loss_is_informational_across_formats():
    new = snapshot(PASSIVE, firmware=None, ot_ports=[], risks=[])
    diff = history.compare_snapshots(snapshot(), new)
    result = drift.analyse(diff, new["hosts"])
    assert {e["kind"] for e in result["events"]} == {
        "identity_unavailable", "port_unassessed", "resolution_unverified"}
    assert not drift.at_least(result, "low")
    assert result["worst"] == "info"
    assert alerting.drift_payload(result)["limitations"] == diff["limitations"]
    assert "resolution_unverified" in alerting.events_csv(result["events"])
    assert "Limited comparison" in drift.format_lines(result)[0]


def test_limitations_alone_do_not_trigger_alerts():
    snap = snapshot(PASSIVE)
    result = drift.analyse(history.compare_snapshots(snap, snap), snap["hosts"])
    assert not result["events"]
    assert "nothing changed" not in " ".join(drift.format_lines(result))


def test_direct_firmware_evidence_still_gates():
    new = snapshot(PASSIVE, firmware="2.0")
    result = drift.analyse(history.compare_snapshots(snapshot(), new), new["hosts"])
    assert drift.at_least(result, "high")
    assert result["events"][0]["kind"] == "firmware_change"


@pytest.fixture
def saved_pair(tmp_path, monkeypatch):
    monkeypatch.setattr(history, "HISTORY_DIR", tmp_path)
    old = history.save_snapshot(snapshot()["hosts"], meta=ACTIVE)
    new = history.save_snapshot(snapshot(PASSIVE, firmware=None, risks=[])["hosts"], meta=PASSIVE)
    return str(old), str(new)


@pytest.mark.parametrize("fmt", ["csv", "json"])
def test_cli_and_web_jobs_agree(saved_pair, monkeypatch, capsys, fmt):
    old, new = saved_pair
    capsys.readouterr()
    monkeypatch.setattr(sys, "argv", ["ot-recon", "drift", "--baseline", old, "--latest", new,
                                      "--format", fmt, "--fail-on", "low"])
    main.main()
    output = capsys.readouterr()
    args = SimpleNamespace(baseline=old, latest=new, format=fmt)
    result = engine.drift_job(args, jobs.Job("drift")).data["drift"]
    if fmt == "json":
        assert json.loads(output.out) == result
    else:
        assert output.out.splitlines() == alerting.events_csv(result["events"]).splitlines()
        assert "Limited comparison" in output.err
    assert result["worst"] == "info"
    args = SimpleNamespace(from_snapshot=old, to_snapshot=new)
    diff = engine.diff_job(args, jobs.Job("diff")).data
    assert diff["limitations"] == result["limitations"]
    assert diff["host_changes"][IP]["unverified_findings"] == [RISK]


def test_reports_qualify_and_escape(capsys):
    old = snapshot(risks=[{"finding": "<script>bad()</script>"}])
    diff = history.compare_snapshots(old, snapshot(PASSIVE, risks=[]))
    html = report_html._section_changes(diff, "older")
    assert "Resolution unverified" in html and "RESOLVED" not in html
    assert "&lt;script&gt;" in html and "<script>" not in html
    reporter.generate_diff_report(diff, "older", "latest")
    assert "Resolution unverified" in capsys.readouterr().out
    absent = history.compare_snapshots(old, {"scan": PASSIVE, "hosts": []})
    html = report_html._section_changes(absent, "older")
    assert "Hosts not observed" in html and "No changes detected" not in html


def test_retention_cannot_remove_baseline_before_gate(tmp_path, monkeypatch):
    monkeypatch.setattr(history, "HISTORY_DIR", tmp_path / "history")
    old = history.save_snapshot(snapshot()["hosts"], meta=ACTIVE)
    args = SimpleNamespace(compare=str(old), fail_on_drift="high", report_name=str(tmp_path / "test"))
    rendered = []
    monkeypatch.setattr(engine, "export_html", lambda *a, **kw: rendered.append(kw["diff"]))
    with pytest.raises(SystemExit) as exc:
        main._export(snapshot(firmware="2.0")["hosts"], PASSIVE, "html", args, keep_snapshots=1)
    assert exc.value.code == 3
    assert not Path(old).exists()
    assert rendered[0]["host_changes"][IP]["firmware_change"] == ("1.0", "2.0")


def test_changed_exclusions_limit_missing_host_conclusions():
    latest = {"scan": dict(ACTIVE, excluded=[IP]), "hosts": []}
    diff = history.compare_snapshots(snapshot(), latest)
    assert diff["unobserved_hosts"] == [IP]
    assert drift.analyse(diff, [])["worst"] == "info"


def test_missing_port_plan_cannot_verify_resolution():
    scan = {"target": IP, "mode": "active"}
    diff = history.compare_snapshots(snapshot(scan), snapshot(scan, risks=[]))
    assert diff["host_changes"][IP]["unverified_findings"] == [RISK]


def test_missing_inventory_is_not_an_empty_inventory(tmp_path):
    path = tmp_path / "invalid.json"
    path.write_text("{}")
    with pytest.raises(ValueError, match="host list"):
        history.load_snapshot(path)


def test_serial_drift_respects_conflicts_and_legacy_api():
    old, new = snapshot(serial_number="001"), snapshot(serial_number="002")
    assert not history.diff_snapshots(old["hosts"], new["hosts"])["host_changes"]
    diff = history.compare_snapshots(old, new)
    assert diff["host_changes"][IP]["serial_number_change"] == ("001", "002")
    assert drift.analyse(diff, new["hosts"])["worst"] == "high"
    new["hosts"][0]["identity_conflicts"] = {"serial_number": ["001", "002"]}
    assert "serial_number_change" not in history.compare_snapshots(old, new)["host_changes"][IP]


def test_colliding_findings_keep_distinct_evidence():
    a, b = (dict(RISK, evidence=e) for e in ("source one", "source two"))
    change = history.compare_snapshots(snapshot(risks=[a]), snapshot(risks=[b, a]))
    assert change["host_changes"][IP]["new_findings"] == [b]
