"""Evidence-aware comparisons use saved metadata, never live transports."""

import pytest

from ot_recon.core import alerting, drift, history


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
