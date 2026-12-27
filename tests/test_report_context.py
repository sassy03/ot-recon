"""Report selection and evidence tests use only temporary local history."""

import re
from types import SimpleNamespace

import pytest

from ot_recon.core import dispositions, engine, history, jobs, report_context, risk


def scan(day, **overrides):
    return dict({"mode": "active", "target": "10.0.0.1", "site": "line",
                 "profile": {"name": "safe"}, "tcp_ports": "102", "udp_scanned": False,
                 "finished": f"2026-01-{day:02d}T10:00:00+05:30"}, **overrides)


def saved(day, hosts=None, **overrides):
    return history.save_snapshot(hosts if hosts is not None else [{"ip": "10.0.0.1"}],
                                 meta=scan(day, **overrides))


def render(path, **kwargs):
    args = SimpleNamespace(**dict(dict(snapshot=str(path), out=None, baseline=None, no_diff=False), **kwargs))
    result = engine.report_job(args, jobs.Job("report"))
    return (engine.OUTPUT_DIR / result.data["path"]).read_text(encoding="utf-8")


@pytest.mark.parametrize("change", [
    dict(target="10.0.0.2"), dict(site="other"), dict(profile={"name": "fast"}),
    dict(mode="passive"), dict(excluded=["10.0.0.2"]), dict(tcp_ports="80,102"),
    dict(assessment={"policy": "new"}),
])
def test_automatic_skips_mismatched_and_later_assessments(change):
    newest = saved(2)
    saved(1)
    saved(3, **change)
    current = saved(4)
    saved(5)
    (current.parent / "bad.json").write_text("{", encoding="utf-8")
    html = render(current)
    assert "Automatic baseline " + newest.name in html
    assert "Skipped 1 unreadable" in html


def test_passive_scope_and_time():
    source = saved(1, mode="passive", target="a.pcap")
    saved(2, mode="passive", target="b.pcap", finished="2026-01-03T06:00:00Z")
    latest = saved(3, mode="passive", target="c.pcap")
    html = render(latest)
    assert "Automatic baseline " + source.name in html
    assert "Passive capture silence" in html


def test_no_baseline_and_explicit_controls(tmp_path):
    other = saved(1, target="10.0.0.2")
    selected = saved(2)
    assert "No comparable earlier assessment" in render(selected)
    assert "section-changes" not in render(selected, no_diff=True)
    html = render(selected, baseline=str(other))
    assert "Explicit baseline" in html and "Scope may differ" in html
    external = tmp_path / selected.name
    external.write_bytes(selected.read_bytes())
    assert "External snapshot" in render(external)


def test_legacy_requires_overlap():
    history.save_snapshot([{"ip": "a"}])
    new = history.save_snapshot([{"ip": "b"}])
    assert "No comparable" in render(new)
    assert "Legacy comparison" in render(history.save_snapshot([{"ip": "a"}]))


def test_live_html_uses_same_selector_before_retention(tmp_path):
    baseline = saved(1)
    saved(2, target="10.0.0.2")
    engine.export_outputs([{"ip": "10.0.0.1"}], scan(3), "html",
                          SimpleNamespace(report_name="live"), keep_snapshots=1, output_dir=tmp_path)
    assert not baseline.exists()
    assert "Automatic baseline " + baseline.name in (tmp_path / "live.html").read_text(encoding="utf-8")


def reviewed_host(firmware="1"):
    findings = [dict(finding="Review this", rule_id="example", severity="Low", detection="port_only"),
                dict(finding="Other", rule_id="other", severity="High", detection="observed")]
    return dict(ip="10.0.0.1", vendor="Vendor", serial_number="007", firmware=firmware,
                coverage={"status": "full", "gaps": []}, risks=findings,
                score_explanation=risk.score_explanation(findings), risk_score=75, risk_severity="High")


def decision(path, state, revision=0):
    snapshot = history.load_current_snapshot(path)
    row = report_context.review(snapshot, path)["findings"][0]
    payload = dict(id=row["id"], revision=revision, state=state, note="<script>operator rationale</script>")
    if "carry" in row:
        payload["basis"] = row["carry"]["token"]
    dispositions.record(snapshot, path.name, payload)
    return row["id"]


def test_export_uses_snapshot_coordinates_and_escapes_review_notes(tmp_path):
    other = dict(ip="10.0.0.2", risk_score=100, risks=[{"finding": "Another", "severity": "Critical"}])
    path = saved(1, [reviewed_host(), other])
    original = path.read_bytes()
    key = decision(path, "confirmed")
    decision(path, "false_positive", 1)
    journal = dispositions.DATABASE.read_bytes()
    html = render(path, no_diff=True)
    assert "Original review requests" in html and "0 open reviews" in html
    assert "Earlier local decisions" in html and "Confirmed" in html
    assert "<script>" not in html and "&lt;script&gt;operator rationale" in html
    assert "Evidence completeness" in html and "Serial number" in html
    card = html.split(f'id="finding-{key}"')[1].split("</div>")[0]
    assert "Review this" in card and "False positive" in card and "Another" not in card
    assert set(re.findall('href="#([^"]+)"', html)) <= set(re.findall('id="([^"]+)"', html))
    assert original == path.read_bytes() and journal == dispositions.DATABASE.read_bytes()
    external = tmp_path / path.name
    external.write_bytes(original)
    assert "operator rationale" not in render(external)


def test_saved_and_live_html_match_dashboard_reopening(tmp_path):
    meta = {"assessment": {"settings": "same"}}
    before = saved(1, [reviewed_host()], **meta)
    decision(before, "not_applicable")
    unchanged = saved(2, [reviewed_host()], **meta)
    html = render(unchanged)
    assert "Carried forward" in html and "Not applicable" in html and before.name in html
    assert "0 open reviews" in html
    engine.export_outputs([reviewed_host("2")], scan(3, **meta), "html",
                          SimpleNamespace(report_name="fresh", no_history=True), output_dir=tmp_path)
    latest = saved(3, [reviewed_host("2")], **meta)
    for html in (render(latest), (tmp_path / "fresh.html").read_text(encoding="utf-8")):
        assert "Reopened by evidence" in html and "Changed asset identity or firmware" in html
        assert before.name in html and "1 open review" in html and "75/100" in html
    decision(latest, "confirmed")
    assert "Reopened by evidence" not in render(latest)


def test_journal_failure_and_legacy_metadata_do_not_imply_completion():
    path = saved(1)
    assert "Missing or incomplete scoring review data" in render(path)
    assert not dispositions.DATABASE.exists()
    dispositions.DATABASE.write_bytes(b"malformed")
    html = render(path)
    assert "Review journal unavailable" in html and "0 open reviews" not in html
    assert "Evidence by host" in html
