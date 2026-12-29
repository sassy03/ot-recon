"""Synthetic records only. No service requests or wall clock dependencies."""
import csv
import json
import sys
from unittest.mock import Mock

import pytest

from ot_recon.core import (advisories, carryforward, coverage, cve, cve_cache, evidence,
                           exporter, findings, history, nvd_client, report_html)


@pytest.fixture
def record(monkeypatch, tmp_path):
    monkeypatch.setattr(cve_cache, "CVE_CACHE_JSON", tmp_path / "cache.json")
    monkeypatch.setattr(nvd_client, "_pace", Mock())
    monkeypatch.setattr(cve, "_load_db", lambda: {})
    monkeypatch.setattr(cve_cache.time, "time", lambda: 1767225600)
    http = Mock()
    monkeypatch.setitem(sys.modules, "requests", http)
    item = dict(id="CVE-EXAMPLE", sourceIdentifier="Example", vulnStatus="Analyzed",
                published="2024-12-01T05:30:00+05:30", lastModified="2025-01-01T00:00:00.000",
                descriptions=[dict(lang="en", value="Widget record")],
                references=[dict(url="https://example.org/notice")])
    http.get.return_value.json.return_value = dict(vulnerabilities=[dict(cve=item)], totalResults=1)
    return item, http.get


def lookup(refresh=False):
    host = dict(ip="192.0.2.1", vendor="Sample", model="Widget")
    host["risks"] = cve.correlate(host, {"live_lookup": True, "refresh": refresh})
    host["coverage"] = coverage.build_host_coverage(host)
    evidence.identify(host)
    finding, = host["risks"]
    return host, finding


def test_frozen_history_and_review(record, monkeypatch):
    item, request = record
    first, original = lookup()
    initial = original["advisory_evidence"][0]
    assert initial["published"] == "2024-12-01T00:00:00+00:00"
    assert initial["reference_host"] == "example.org"
    assert initial["issues"] == []
    monkeypatch.setattr(cve_cache.time, "time", lambda: 1767229200)
    cached, hit = lookup()
    request.assert_called_once()
    assert hit["advisory_evidence"][0]["age_seconds"] == 3600
    assert carryforward._finding_basis(first, original, 0) == carryforward._finding_basis(cached, hit, 0)
    assert carryforward._host_basis({}, first) == carryforward._host_basis({}, cached)
    _, unchanged = lookup(True)
    assert unchanged["advisory_evidence"][0]["history"] == initial["history"]
    item["lastModified"] = "2025-03-01T00:00:00Z"
    after, updated = lookup(True)
    assert updated["finding_id"] == original["finding_id"]
    assert len(updated["advisory_evidence"][0]["history"]) == 2
    assert "changed metadata" in " ".join(advisories.lines(updated))
    assert len(initial["history"]) == 1
    assert carryforward._finding_basis(first, original, 0) != carryforward._finding_basis(after, updated, 0)
    assert lookup()[1]["advisory_evidence"][0]["history"] == updated["advisory_evidence"][0]["history"]


def test_duplicate_local_record_keeps_both_sources(record, monkeypatch):
    monkeypatch.setattr(cve, "_vendor_key", lambda _: "example")
    local = dict(id="CVE-EXAMPLE", title="Example", severity="Low", match={"model_contains": ["Widget"]},
                 advisory="https://example.org/notice",
                 advisory_metadata=dict(publisher="Example", published="2024-01-01", lastModified="2025-01-01",
                                        reviewed="2025-03-01", revision="2",
                                        history=[dict(revision="1", modified="2024-01-01")]))
    monkeypatch.setattr(cve, "_load_db", lambda: {"example": [local]})
    for _ in range(2):
        host, finding = lookup()
        assert host["cve_status"]["live"]["duplicates"] == 1
        assert finding["source"] == "local_db"
        a, b = finding["advisory_evidence"]
        assert a["revision"] == "2" and a["reviewed"] == "2025-03-01"
        assert b["provider"] == "nvd"
        assert advisories.quality(finding) == "Metadata present"
        assert "Declared revisions" in report_html._render_finding(finding)


def test_render_and_export_frozen_snapshot(record, tmp_path):
    item, _ = record
    item.update(sourceIdentifier="<script>bad()</script>", published="invalid", vulnStatus="Rejected")
    host, finding = lookup()
    assert advisories.quality(finding) == "Source limitations"
    page = report_html.render_html([host])
    assert "<script>bad()" not in page and "&lt;script&gt;bad()" in page
    assert "invalid source date" in page and "provider status requires review" in page
    assert "1 with source limitations" in report_html.render_executive_html([host])
    path = history.save_snapshot([host], meta={"mode": "passive"})
    saved = history.load_current_snapshot(path)
    row, = findings.snapshot_view(saved, path.name)["rows"]
    assert "Observed revisions" in " ".join(row["advisory_lines"])
    assert row["advisory_quality"] == "Source limitations"
    out = tmp_path / "data.csv"
    exporter.export_csv([host], out)
    with out.open(encoding="utf-8-sig") as f:
        assert json.loads(next(csv.DictReader(f))["advisory_evidence"]) == finding["advisory_evidence"]


def test_bounded_revision_history_and_regression(record):
    item, _ = record
    for day in range(1, 11):
        item["lastModified"] = f"2025-01-{day:02}T00:00:00Z"
        lookup(True)
    item["lastModified"] = "2025-01-02T00:00:00Z"
    source = lookup(True)[1]["advisory_evidence"][0]
    assert len(source["history"]) == 8
    assert "revision date regressed" in source["issues"]
    assert source["history"][0]["modified"].startswith("2025-01-04")


def test_legacy_and_malformed_metadata():
    finding = dict(cve="EXAMPLE", source="local_db")
    assert advisories.quality(finding) == "Unrecorded"
    assert not list(advisories.lines(finding))
    assert advisories.review_basis(finding) == finding
    item = advisories.local(dict(id="EXAMPLE", advisory="https://user:pass@invalid",
                                 advisory_metadata={"published": "2026-02-02", "lastModified": "2026-01-01",
                                                    "reviewed": "2025-02-02", "history": [None]}))
    assert not item["reference_host"]
    assert "revision precedes publication" in item["issues"]
    assert "source date after observation" in item["issues"]
    assert "pass@" not in str(item)


def test_legacy_cache_does_not_invent_provider_dates(record):
    _, request = record
    cve_cache.set_cached("Sample", "Widget", [dict(id="CVE-EXAMPLE", title="Old")])
    _, finding = lookup()
    request.assert_not_called()
    source, = finding["advisory_evidence"]
    assert source["published"] is source["modified"] is None
    assert not source["history"] and "revision history unavailable" in source["issues"]


def test_revision_without_new_timestamp_and_cache_write_failure(record, monkeypatch):
    item, _ = record
    _, first = lookup()
    item["descriptions"][0]["value"] = "Widget revised notice"
    monkeypatch.setattr(cve_cache, "save_cache", Mock(side_effect=PermissionError()))
    host, second = lookup(True)
    assert host["cve_status"]["live"]["cache_write_failed"]
    assert "changed title" in " ".join(advisories.lines(second))
    assert lookup()[1]["advisory_evidence"][0]["history"] == first["advisory_evidence"][0]["history"]


def test_slot_provenance_and_out_of_scope_host(record):
    host = dict(ip="192.0.2.3", vendor="Sample", model="Unrelated",
                chassis_modules=[{"slot": 3, "model": "Widget"}])
    finding, = cve.correlate(host, {"live_lookup": True})
    assert finding["slot"] == 3
    assert finding["advisory_evidence"][0]["publisher"] == "Example"
    assert host["cve_status"]["live"]["added"] == 0
