import pytest

from ot_recon import main
from ot_recon.core import assets, engine, evidence, history, jobs, remediation, risk
from tests.test_assets import DEVICE
from tests.test_comparison import ACTIVE


def ingest(findings=True, mode="active", coverage="full", finished=None):
    host = dict(DEVICE, risks=[dict(finding="example", severity="High", rule_id="example")]
                if findings else [], coverage={"status": coverage})
    evidence.identify(host)
    finished = finished or ("2026-06-01T01:00:00Z" if findings else "2026-06-01T02:00:00Z")
    context = dict(ACTIVE, mode=mode, finished=finished, assessment=evidence.assessment(ACTIVE, {}))
    return assets.ingest("default", history.save_snapshot([host], meta=context))["observations"][0]


def run(action, identifier, *args):
    ns = main.build_parser().parse_args(["assets", action, "--id", identifier, *args])
    return engine.assets_job(ns, jobs.Job("assets")).data


def decision(asset, index, state, *args):
    finding = run("risks", asset)["findings"][0]["finding"]
    return run("disposition", asset, "--observation", str(index), "--finding", finding,
               "--state", state, "--owner", "engineering", "--note", "WO-42", *args)


def test_observation_bound_verification_and_recurrence():
    asset = ingest()["asset"]
    assert run("criticality", asset, "--level", "critical", "--note", "safety")["criticality"] == "critical"
    assert decision(asset, 1, "planned")["findings"][0]["state"] == "planned"
    ingest(False, mode="passive")
    with pytest.raises(engine.EngineError, match="Refresh"):
        decision(asset, 1, "verified")
    with pytest.raises(engine.EngineError, match="Comparable"):
        decision(asset, 2, "verified")
    ingest(False, coverage="limited")
    with pytest.raises(engine.EngineError, match="Comparable"):
        decision(asset, 3, "verified")
    ingest(False)
    assert decision(asset, 4, "verified")["findings"][0]["state"] == "verified"
    ingest()
    assert run("risks", asset)["findings"][0]["state"] == "reopened"


def test_acceptance_expires(monkeypatch):
    asset = ingest()["asset"]
    monkeypatch.setattr(remediation, "now", lambda: "2026-01-01T00:00:00Z")
    end = "2026-02-01T00:00:00Z"
    assert decision(asset, 1, "accepted", "--until", end)["findings"][0]["state"] == "accepted"
    monkeypatch.setattr(remediation, "now", lambda: end)
    assert run("risks", asset)["findings"][0]["state"] == "expired"
    with pytest.raises(engine.EngineError):
        decision(asset, 1, "accepted", "--until", end)


def test_score_is_explainable():
    result = risk.score_explanation([{"severity": "Critical"}] * 3, "PLC")
    assert result["review_count"] == 3 and result["score"] == 0
    assert result["legacy"]["raw"] == 120 and result["legacy"]["score"] == 100
    assert result["legacy"]["multiplier"] == 1.2


def test_backfill_cannot_verify_resolution():
    asset = ingest()["asset"]
    ingest(False, finished="2025-12-31T23:59:00Z")
    with pytest.raises(engine.EngineError, match="Comparable"):
        decision(asset, 2, "verified")
