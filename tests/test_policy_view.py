"""Policy overlays for archived service evidence."""
import pytest

from ot_recon.core import assurance, evidence, history, playback, policy_view, topology, zones
from tests.test_playback import recording, row


CONFIG = {"zones": {"Plant": ["192.0.2.0/24"], "Cell": ["192.0.2.2/32"], "Spare": ["203.0.113.0/24"]},
          "conduits": [{"from": "Plant", "to": "Cell", "ports": [102]},
                       {"from": "Cell", "to": "Spare"}]}


def snapshot(day, config=CONFIG, rows=None):
    if rows is None:
        rows = [row(), row(102, transport="udp"), row(102, src="192.0.2.2", dst="192.0.2.1"),
                row(80, dst="192.0.2.3"), row(443, dst="198.51.100.1")]
    scan = dict(mode="passive", finished=f"2026-01-{day:02d}T12:00:00Z")
    policy = zones.load_policy(config)
    unique = {(r["src"], r["dst"], r["port"], r["transport"]): r for r in rows}
    result = zones.annotate([], scan, policy, list(unique.values()))
    for f in result["findings"]:
        evidence.identify(dict(ip=f["ip"], risks=[f]))
    return recording(day, *rows, assurance=assurance.record(config, scan, policy, result),
                     finished=scan["finished"], quality={"interfaces": len({r["interface"] for r in rows}) or 1})


def overlay(path):
    return topology.project(history.load_current_snapshot(path), path.name)["policy"]


def test_direction_prefix_and_unobserved_declarations():
    view = overlay(snapshot(1))
    assert view["status"] == "recorded"
    assert view["membership"]["192.0.2.2"] == "Cell"
    assert view["crossings"] == 3 and view["violations"] == 2
    assert [r["status"] for r in view["rows"]] == ["violation", "permitted", "violation", "internal", "unassigned"]
    assert [r.get("severity") for r in view["rows"]][::2] == ["High", "Critical", None]
    assert view["conduits"][1]["status"] == "insufficient_evidence"
    assert view["zones"] == CONFIG["zones"]


def test_duplicate_interfaces_and_empty_recording():
    view = overlay(snapshot(1, rows=[row(), dict(row(), interface=1)]))
    assert view["violations"] == view["crossings"] == 1
    assert view["rows"][0] == view["rows"][1]
    assert overlay(snapshot(2, rows=[]))["rows"] == []
    assert overlay(recording(3, row())) is None


@pytest.mark.parametrize("corrupt", ["revision", "violations", "ports", "status", "prefix", "basis"])
def test_inconsistent_records_never_imply_permission(corrupt):
    snap = history.load_current_snapshot(snapshot(1))
    saved = snap["scan"]["assurance"]
    if corrupt == "ports":
        saved["conduits"][0]["ports"] = ["oops"]
    elif corrupt == "status":
        saved["conduits"][0]["status"] = "insufficient_evidence"
    elif corrupt == "prefix":
        saved["zones"]["Cell"].append("192.0.2.0/24")
    else:
        saved[corrupt] = None
    data = topology.project(snap, "test")
    assert data["policy"] == {"status": "unverified"}
    assert len(data["communications"]["flows"]) == 5


def test_changed_rules_with_constant_traffic():
    snapshot(1)
    snapshot(2, dict(CONFIG, conduits=[]))
    path = snapshot(3, dict(CONFIG, conduits=[{"from": "Plant", "to": "Cell"}]))
    _, second, third = playback.build(path)["frames"]
    assert not second["comparison"]["changes"]
    delta = second["comparison"]["policy"]
    assert delta["status"] == "policy_changed"
    assert delta["severity_changes"] == [0]
    assert delta["newly_recorded"] == [1]
    assert len(delta["removed"]) == 2
    assert third["comparison"]["policy"]["not_recorded"] == [0, 1]
    view = overlay(path)
    assert policy_view.compare(view, view, True)["status"] == "withheld"
    assert policy_view.compare(None, view, False)["status"] == "unavailable"


def test_historical_exception_expiry_and_export_privacy(tmp_path):
    fid = overlay(snapshot(1))["rows"][0]["finding_id"]
    config = dict(CONFIG, segmentation_exceptions=[dict(
        finding_id=fid, ticket="private-ticket", approved_by="private-approver",
        start="2026-01-01T00:00:00Z", end="2026-01-03T00:00:00Z")])
    assert overlay(snapshot(2, config))["exceptions"] == {fid: ["active"]}
    path = snapshot(3, config)
    assert overlay(path)["exceptions"] == {fid: ["expired"]}
    data = playback.build(path)
    delta = data["frames"][-1]["comparison"]["policy"]
    assert delta["status"] == "same_policy" and delta["exception_changes"] == [0]
    target = tmp_path / "view.html"
    topology.write_html(data, target)
    html = target.read_text(encoding="utf-8")
    assert fid in html and "private-ticket" not in html and "private-approver" not in html
