import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from ot_recon.core import demo, engine, jobs, quality, report_html


def test_brief_uses_aggregate_evidence_without_engineering_details():
    hosts = [{"ip": "192.0.2.3", "model": "Private model", "coverage": {"status": "limited"},
              "risks": [{"severity": "Critical", "finding": "Private finding"}]}]
    ctx = {"target": "Private scope", "finished": "<script>bad</script>", "mode": "passive",
           "segmentation_findings": [{"severity": "High"}], "segmentation": {"violations": 1}}
    review = quality.assess({"hosts": hosts, "scan": ctx})
    review.update(findings=[{"state": "reopened", "note": "Private note"}, {"state": "confirmed"}],
                  open_reviews=1)
    diff = {"new_hosts": ["192.0.2.3"], "unobserved_hosts": ["Private address"],
            "limitations": ["Private reason"], "reviewed_drift": {"review": {
                "pending": 2, "acknowledged": 1, "approval": {"note": "Private approval"}}}}
    brief = report_html.render_executive_html(hosts, ctx, diff, "older",
                                              comparison="Explicit baseline Private file", review=review)
    assert "Private" not in brief and "192.0.2.3" not in brief and "<script>" not in brief
    assert "&lt;script&gt;" in brief and "Passive observation" in brief
    assert '2</div><div class="tile-l">Critical or high' in brief
    assert "Open reviews &middot; 1 (including 1 reopened)" in brief and "1 confirmed" in brief
    assert "1 partial or limited" in brief and "segmentation violations" in brief
    assert "Limited comparison" in brief and "1 unobserved" in brief and "2 pending" in brief
    assert "default-src 'none'" in brief and '<a href="#' not in brief


def test_empty_and_legacy_evidence_do_not_imply_clearance():
    empty = report_html.render_executive_html([])
    assert "No assets recorded" in empty and "Change status is unknown" in empty
    assert "Operator decisions unavailable" in empty
    legacy = report_html.render_executive_html([{"ip": "192.0.2.4"}], show_changes=False)
    assert "1 unknown" in legacy and "Change review" not in legacy


def test_inventory_pair_keeps_all_formats_together(tmp_path, monkeypatch):
    monkeypatch.setattr(engine.report_context, "automatic", lambda *a: (None, None, None))
    monkeypatch.setattr(engine.report_context, "review", quality.assess)
    previous = tmp_path / "line.2.executive.html"
    previous.write_text("existing")
    args = SimpleNamespace(no_history=True, report_name="line.2.html")
    job = jobs.Job("passive")
    artifacts = engine.export_outputs([], {"mode": "passive"}, "all", args, output_dir=tmp_path, job=job)
    assert previous.read_text() == "existing"
    assert {Path(a["path"]).name for a in artifacts} == {
        "line.2_1" + suffix for suffix in (".html", ".executive.html", ".json", ".csv")}
    assert artifacts == job.artifacts
    assert "Passive observation" in (tmp_path / "line.2_1.executive.html").read_text(encoding="utf8")


def test_external_report_and_demo_register_both_files(tmp_path):
    source = tmp_path / "external.json"
    source.write_text(json.dumps({"hosts": [], "scan": {}, "timestamp": "2026-11-12"}))
    out = tmp_path / "report.html"
    args = SimpleNamespace(snapshot=str(source), no_diff=True, out=str(out))
    job = jobs.Job("report")
    result = engine.report_job(args, job)
    brief = Path(result.data["executive_path"]).read_text(encoding="utf8")
    assert "2026-11-12" in brief and "Change review" not in brief
    assert result.data["path"] == str(out) and result.artifacts == job.artifacts
    assert [a["kind"] for a in result.artifacts] == ["html", "executive_html"]
    demo_result = engine.demo_job(args, jobs.Job("demo"))
    assert Path(demo_result.data["path"]).name == "report_1.html"
    assert "Synthetic demonstration" in Path(demo_result.data["executive_path"]).read_text(encoding="utf8")


def test_direct_engineering_api_remains_single_file(tmp_path):
    hosts, ctx = demo.build_demo_data()
    report_html.export_html(hosts, tmp_path / "single.html", ctx)
    assert [p.name for p in tmp_path.glob("*.html")] == ["single.html"]


def test_concurrent_collision_does_not_leave_an_orphan_brief(tmp_path):
    path = report_html.available_report_path(tmp_path / "shared.html")
    path.write_text("other job")
    with pytest.raises(FileExistsError):
        report_html.export_html([], path, executive=True)
    assert path.read_text() == "other job"
    assert not report_html.executive_path(path).exists()
