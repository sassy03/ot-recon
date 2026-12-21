import pytest

from ot_recon.core import assurance, drift, evidence, history, report_html, zones
from tests.test_zones import CONFIG, _flow, _host


def assess(config, mode="passive", flows=()):
    ctx = {"finished": "2026-06-01T12:00:00Z", "mode": mode}
    policy = zones.load_policy(config)
    host = _host("192.168.10.5")
    result = zones.annotate([host], ctx, policy, flows)
    evidence.identify(host)
    ctx["assurance"] = assurance.record(config, ctx, policy, result)
    return {"hosts": [host], "scan": ctx}


def test_conduit_basis_and_policy_history():
    allowed = _flow("192.168.50.9", "192.168.10.5", 102)
    internal = _flow("192.168.10.4", "192.168.10.5", 102)
    baseline = assess(CONFIG, flows=[allowed, internal])
    review = baseline["scan"]["assurance"]
    assert review["crossings"] == 1
    assert "<td>1</td><td>1</td>" in report_html._section_segmentation(baseline["scan"])
    assert review["conduits"][0]["status"] == "traffic"
    assert assess(CONFIG)["scan"]["assurance"]["conduits"][0]["status"] == "insufficient_evidence"
    active = assess(CONFIG, "active", [allowed])
    assert active["scan"]["assurance"]["conduits"][0]["status"] == "reachability"
    assert assurance.compare(baseline["scan"], active["scan"])["basis_changed"]
    now = assess(dict(CONFIG, conduits=[]), flows=[allowed])
    diff = history.compare_snapshots(baseline, now)
    delta = drift.analyse(diff, now["hosts"])["assurance"]
    assert delta["status"] == "policy_changed"
    assert delta["removed"] == [("dmz", "process", (102,))]
    assert len(delta["new_violations"]) == 1
    assert "policy_changed" in report_html._section_changes(diff, "previous")
    assert assurance.compare({}, now["scan"]) == {"status": "insufficient_history"}


def test_exception_annotation_never_suppresses_violations():
    flow = _flow("192.168.50.9", "192.168.10.5", 502)
    first = assess(CONFIG, flows=[flow])
    finding = first["scan"]["assurance"]["violations"][0]
    row = dict(finding_id=finding, ticket="<ticket>", approved_by="ops",
               start="2026-06-01T11:00:00Z", end="2026-06-01T12:00:00Z")
    config = dict(CONFIG, segmentation_exceptions=[row])
    expired = assess(config, flows=[flow])
    assert expired["scan"]["assurance"]["exceptions"][0]["status"] == "expired"
    row["end"] = "2026-06-01T12:00:00.000000001Z"
    active = assess(config, flows=[flow])
    assert active["scan"]["assurance"]["exceptions"][0]["status"] == "active"
    assert active["hosts"] == first["hosts"]
    assert "&lt;ticket&gt;" in report_html._section_segmentation(active["scan"])
    row["end"] = row["start"]
    with pytest.raises(ValueError):
        assess(config, flows=[flow])
