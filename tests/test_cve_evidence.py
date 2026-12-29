"""Applicability explanations over existing assessment evidence."""
from copy import deepcopy
import csv
import json

import pytest

from ot_recon.core import (applicability, carryforward, cve, cve_evidence, evidence, exporter,
                           findings, history, report_html, risk)


def rule(**updates):
    checks = [dict(name=field, result="met", observed=value)
              for field, value in zip(("vendor", "model", "firmware"), ("Example", "Widget", "1"))]
    return dict(dict(cve="TEST-1", also=["ALIAS"], status="confirmed", preconditions=checks), **updates)


def item(**updates):
    return dict(dict(source="local_db", cve="TEST-1", detection="version_matched",
                     finding="Example", severity="High"), **updates)


def test_missing_firmware_check_preserves_original_verdict(monkeypatch):
    monkeypatch.setattr(cve, "_vendor_key", lambda _: "example")
    entry = dict(id="TEST-1", match={"model_contains": ["Widget"]})
    result = applicability.assess_entry({"vendor": "Example", "model": "Widget"}, entry, "example")
    assert result["status"] == "confirmed" and result["confidence"] == "high"
    assert result["applicability_evidence"]["confidence"] == "limited"
    assert result["applicability_evidence"]["missing"] == ["firmware"]
    assert "Missing or unchecked: firmware" in applicability.summarize(result)


def test_service_absence_is_not_exclusion():
    saved = rule(status="not_applicable")
    saved["preconditions"].append(dict(name="port", result="unmet"))
    detail = cve_evidence.rule(saved)
    assert detail["confidence"] == "limited" and detail["unmet"] == ["port"]
    assert "cannot establish exclusion" in detail["explanation"]
    assert not detail["missing"]


@pytest.mark.parametrize("change,expected", [
    ({"identity_conflicts": {"firmware": ["1", "2"]}}, "conflicting"),
    ({"identity_evidence": {"model": [dict(value="Other", kind="observed")]}}, "conflicting"),
    ({"identity_evidence": {"model": [dict(value="Widget", kind="inferred")]}}, "limited"),
    ({"cve_applicability": []}, "unrecorded"),
    ({"cve_applicability": [rule(), rule(status="not_applicable")]}, "conflicting"),
    ({"cve_applicability": [rule(), rule()]}, "limited"),
    ({}, "supported"),
])
def test_frozen_legacy_explanation(change, expected):
    host = dict(model="Widget", cve_applicability=[rule()])
    host.update(change)
    before = deepcopy(host)
    assert cve_evidence.view(host, item(cve="ALIAS"))["confidence"] == expected
    assert host == before


def test_module_never_inherits_parent_and_external_stays_limited():
    host = dict(cve_applicability=[rule()], chassis_modules=[dict(slot=0, model="A"), dict(slot=0, model="B")])
    assert cve_evidence.view(host, item(slot=0))["confidence"] == "conflicting"
    assert cve_evidence.view(host, item(slot=1))["confidence"] == "limited"
    assert cve_evidence.view(host, item())["confidence"] == "supported"
    external = item(source="nvd_live", candidate_basis="description_only")
    result = cve_evidence.view(host, external)
    assert result["confidence"] == "limited" and "Description text only" in result["explanation"]
    assert cve_evidence.view(host, item(cve="TEST-1, OTHER"))["missing"] == ["alias coverage"]


def test_bad_and_inconsistent_legacy_evidence():
    for check in (None, {}, dict(name="firmware", result="unknown")):
        saved = rule()
        saved["preconditions"].append(check)
        assert cve_evidence.rule(saved)["confidence"] == "conflicting"
    saved = rule()
    saved["preconditions"][2]["observed"] = None
    assert cve_evidence.rule(saved)["confidence"] == "limited"
    assert cve_evidence.view({}, item(applicability_evidence={"version": 3}))["confidence"] == "unrecorded"


def test_score_id_and_review_stability():
    host = dict(ip="192.0.2.4", risks=[item()], cve_applicability=[rule()])
    evidence.identify(host)
    before = deepcopy(host)
    cve_evidence.annotate(host, host["risks"])
    host["cve_applicability"][0]["applicability_evidence"] = cve_evidence.rule(rule())
    evidence.identify(host)
    assert host["risks"][0]["finding_id"] == before["risks"][0]["finding_id"]
    assert risk.score_explanation(host["risks"], host=host) == risk.score_explanation(before["risks"], host=before)
    assert carryforward._finding_basis(host, host["risks"][0], 0) == carryforward._finding_basis(
        before, before["risks"][0], 0)


def test_assessment_to_findings_reports_and_csv(tmp_path, monkeypatch):
    entry = dict(id="TEST-1", title="Example", severity="High",
                 match={"model_contains": ["Widget"], "firmware_lt": "2"})
    monkeypatch.setattr(cve, "_vendor_key", lambda _: "example")
    monkeypatch.setattr(cve, "_load_db", lambda: {"example": [entry]})
    host = dict(ip="192.0.2.4", vendor="Example", model="Widget", firmware="1", ot_ports=[],
                identity_conflicts={"firmware": ["1", "2"]})
    risk.assess_risk([host])
    detail = host["risks"][0]["applicability_evidence"]
    assert detail["confidence"] == "conflicting"
    assert detail["conflicts"] == ["firmware"]
    assert "Conflicting evidence: firmware" in report_html.render_html([host])
    assert "1 conflicting" in report_html.render_executive_html([host])
    path = history.save_snapshot([host], meta={"mode": "passive"})
    monkeypatch.setattr(cve, "_load_db", lambda: pytest.fail("historical views must not re-evaluate"))
    snap = history.load_current_snapshot(path)
    row, = findings.snapshot_view(snap, path.name)["rows"]
    assert row["applicability_confidence"] == "conflicting"
    assert row["technical"]["applicability_lines"] == row["applicability_lines"]
    target = tmp_path / "export.csv"
    exporter.export_csv([host], target)
    with target.open(encoding="utf-8-sig") as stream:
        exported, = csv.DictReader(stream)
    assert exported["applicability_confidence"] == "conflicting"
    assert json.loads(exported["applicability_evidence"]) == detail
