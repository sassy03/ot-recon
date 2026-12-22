import csv
import json

from ot_recon.core import coverage, drift, exporter, history, identity, reporter, report_html


IP = "10.0.0.1"


def snapshot(*values):
    host = {"ip": IP, "firmware": values[0], "coverage": {"status": "full"}}
    obs = identity.Observations()
    for value in values:
        obs.record("fixture", {"firmware": value}, None)
    obs.attach(host)
    return {"hosts": [host], "scan": {"mode": "passive"}}


def test_conflicts_require_distinct_observed_values():
    obs = identity.Observations()
    obs.record("a", {"vendor": "Example  Corp", "model": "001", "firmware": "Unknown"}, None)
    obs.record("b", {"vendor": "example corp", "model": "01", "firmware": "1.0"}, None)
    obs.record("c", {"vendor": "Other"}, None, inferred=("vendor",))
    host = {}
    obs.attach(host)
    assert host["identity_conflicts"] == {"model": ["001", "01"]}
    assert len(host["identity_evidence"]["firmware"]) == 1
    assert host["identity_evidence"]["vendor"][-1]["kind"] == "inferred"
    cov = coverage.build_host_coverage(host)
    assert cov["status"] == "limited"
    assert any("Conflicting model" in gap for gap in cov["gaps"])


def test_conflicts_survive_history_and_qualify_drift(tmp_path):
    old, new = snapshot("1"), snapshot("2", "1")
    saved = history.save_snapshot(new["hosts"], history_dir=tmp_path, meta=new["scan"])
    restored = history.load_snapshot(saved)
    assert restored["hosts"] == new["hosts"]
    diff = history.compare_snapshots(old, restored)
    result = drift.analyse(diff, restored["hosts"])
    assert [e["kind"] for e in result["events"]] == ["identity_conflict"]
    assert result["worst"] == "medium"
    assert not drift.at_least(result, "high")
    assert history.compare_snapshots(new, snapshot("1", "2", "2"))["host_changes"] == {}
    changed = history.compare_snapshots(new, snapshot("1", "3"))
    delta = changed["host_changes"][IP]["identity_conflict_changes"]["firmware"]
    assert delta == {"before": ["1", "2"], "after": ["1", "3"]}
    lost = drift.analyse(history.compare_snapshots(new, old), old["hosts"])
    assert lost["events"][0]["kind"] == "identity_conflict_unobserved"
    assert lost["worst"] == "info"


def test_conflicts_block_resolution_even_on_legacy_comparison():
    old = {"hosts": [{"ip": IP, "risks": [{"finding": "Old finding"}]}]}
    new = {"hosts": snapshot("1", "2")["hosts"]}
    change = history.compare_snapshots(old, new)["host_changes"][IP]
    assert change["unverified_findings"] == old["hosts"][0]["risks"]
    assert "firmware_change" not in change
    assert "resolved_findings" not in change


def test_reports_and_exports_preserve_hostile_evidence(tmp_path, capsys):
    hostile = "<script>alert(1)</script>[bold]"
    hosts = snapshot("1.0", hostile)["hosts"]
    host = hosts[0]
    host.update(type="PLC", vendor="Example", confidence="High", risks=[])
    page = report_html.render_html(hosts)
    assert "Identity conflict for firmware" in page
    assert "Identity provenance" in page and "fixture" in page
    assert hostile not in page and "&lt;script&gt;" in page
    reporter.generate_report(hosts)
    output = capsys.readouterr().out
    assert "Identity conflict for firmware" in output and hostile in output
    assert "fixture" in output

    exporter.export_csv(hosts, tmp_path / "out.csv")
    exporter.export_json(hosts, tmp_path / "out.json")
    with (tmp_path / "out.csv").open(newline="") as stream:
        row = next(csv.DictReader(stream))
    saved = json.loads((tmp_path / "out.json").read_text())["hosts"][0]
    for key in ("identity_evidence", "identity_conflicts"):
        assert json.loads(row[key]) == saved[key] == host[key]


def test_legacy_exports_do_not_invent_evidence(tmp_path):
    hosts = [{"ip": IP, "model": "Legacy"}]
    exporter.export_csv(hosts, tmp_path / "legacy.csv")
    assert "identity_evidence" not in (tmp_path / "legacy.csv").read_text()
    assert "Identity provenance" not in report_html.render_html(hosts)
