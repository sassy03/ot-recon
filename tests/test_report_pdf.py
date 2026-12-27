"""Exercise the export contract without launching a browser or requiring PDF extras."""

import json
import sys
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace

import pytest

from ot_recon import main
from ot_recon.core import artifacts, engine, jobs, report_pdf


@pytest.fixture
def printer(monkeypatch):
    rendered = []

    def fake(documents):
        rendered.extend(documents)
        return [b"%PDF-engineering", b"%PDF-executive"]

    monkeypatch.setattr(report_pdf, "_print_pair", fake)
    return rendered


def test_demo_pair_and_revision(tmp_path, printer):
    path = tmp_path / "line.2.pdf"
    args = main.build_parser().parse_args(["demo", "--format", "pdf", "--out", str(path)])
    old = tmp_path / "line.2.executive.pdf"
    old.write_bytes(b"existing")
    job = jobs.Job("demo")
    result = engine.demo_job(args, job)
    assert old.read_bytes() == b"existing"
    assert result.output_format == "pdf" and job.artifacts == result.artifacts
    assert [a["kind"] for a in result.artifacts] == ["pdf", "executive_pdf"]
    assert Path(result.data["path"]).name == "line.2_1.pdf"
    assert Path(result.data["path"]).read_bytes() == b"%PDF-engineering"
    assert Path(result.data["executive_path"]).read_bytes() == b"%PDF-executive"
    assert "Asset Inventory" in printer[0][1] and "Synthetic demonstration" in printer[1][1]
    assert "10.10.40.10" not in printer[1][1]
    assert len(list(artifacts.files(tmp_path))) == 3
    assert not list(tmp_path.glob("*.html"))


def test_external_snapshot_respects_no_diff(tmp_path, printer):
    source = tmp_path / "snapshot.json"
    source.write_text(json.dumps({"hosts": [], "scan": {}, "timestamp": "2026-01-02"}))
    args = main.build_parser().parse_args(["report", "--format", "pdf", "--snapshot", str(source),
                                          "--no-diff", "--out", str(tmp_path / "summary.html")])
    result = engine.report_job(args, jobs.Job("report"))
    assert Path(result.data["path"]).name == "summary.pdf"
    assert all("2026-01-02" in html for _, html in printer)
    assert 'id="section-changes"' not in printer[0][1] and "Change review" not in printer[1][1]
    assert "Operator decisions unavailable" in printer[1][1]


@pytest.mark.parametrize("mode", ["scan", "passive"])
def test_inventory_pdf(mode, printer, tmp_path, monkeypatch):
    monkeypatch.setattr(engine.report_context, "automatic", lambda *a: (None, None, None))
    args = main.build_parser().parse_args([mode, *(["--pcap"] if mode == "passive" else []),
                                          "sample", "--format", "pdf", "--no-history"])
    result = engine.export_outputs([], {"mode": mode}, args.format, args, output_dir=tmp_path)
    assert [row["kind"] for row in result] == ["pdf", "executive_pdf"]
    assert ("Passive observation" in printer[1][1]) == (mode == "passive")


def test_dependency_error_no_partial_files(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "playwright.sync_api", None)
    with pytest.raises(engine.EngineError, match="pdf extra"):
        engine.demo_job(SimpleNamespace(format="pdf", out=tmp_path / "demo.pdf"), jobs.Job("demo"))
    assert not list(tmp_path.glob("*.pdf"))


@pytest.mark.parametrize("skip", [True, False])
def test_renderer_failure_honours_snapshot_policy(tmp_path, monkeypatch, skip):
    monkeypatch.setitem(sys.modules, "playwright.sync_api", None)
    monkeypatch.setattr(engine.report_context, "automatic", lambda *a: (None, None, None))
    job = jobs.Job("passive")
    with pytest.raises(engine.EngineError, match="pdf extra"):
        engine.export_outputs([], {}, "pdf", SimpleNamespace(no_history=skip), output_dir=tmp_path, job=job)
    assert [row["kind"] for row in job.artifacts] == ([] if skip else ["snapshot"])


def test_collision_rolls_back_companion(tmp_path, printer):
    path = tmp_path / "full.pdf"
    path.write_bytes(b"other job")
    with pytest.raises(FileExistsError):
        report_pdf.export_pdf([], path)
    assert path.read_bytes() == b"other job"
    assert not (tmp_path / "full.executive.pdf").exists()


def test_metadata_round_trip():
    pdf = pytest.importorskip("pypdf")
    source = pdf.PdfWriter()
    source.add_blank_page(width=600, height=800)
    source.add_blank_page(width=600, height=800)
    raw = BytesIO()
    source.write(raw)
    stamp = "D:20260102030405Z"
    for title in ("OT-Recon Executive Brief", "OT-Recon Engineering Report"):
        data = report_pdf._stamp(raw.getvalue(), title, stamp, pdf.PdfWriter)
        result = pdf.PdfReader(BytesIO(data))
        assert len(result.pages) == 2
        assert result.metadata.title == title and result.metadata.author == "OT-Recon"
        assert result.metadata["/CreationDate"] == stamp == result.metadata["/ModDate"]
