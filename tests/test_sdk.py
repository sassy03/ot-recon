import csv
import json

import pytest

from ot_recon import main, sdk
from ot_recon.core import assets, engine, jobs
from tests.test_assets import DEVICE, saved


@pytest.fixture
def registry(tmp_path):
    host = dict(DEVICE, model=" =formula", risks=[
        {"cve": "CVE-2025-12345, CVE-2025-12345, unknown", "finding": "private label"}])
    path = saved(tmp_path, "first", host)
    assets.ingest("private", path)
    assets.ingest("other", path)
    return sdk.inventory("private")


def test_read_only_and_compatibility(tmp_path):
    assert not sdk.inventory()["assets"]
    assert not assets.DATABASE.exists()
    with pytest.raises(ValueError):
        sdk.inventory(version=2)
    with pytest.raises(ValueError):
        sdk.project({"version": False, "assets": []})


def test_fields_and_site_filter(registry):
    row, = registry["assets"]
    assert row["site"] == "private"
    assert set(sdk.schema()["properties"]["assets"]["items"]["required"]) == set(row)
    before = assets.DATABASE.read_bytes()
    assert sdk.inventory("private") == registry
    assert assets.DATABASE.read_bytes() == before


def test_cmdb_profile_and_non_overwrite(registry, tmp_path):
    mapping = tmp_path / "profile.json"
    mapping.write_text(json.dumps({"version": 1, "columns": {"CI": "asset_id", "Equipment": "model"}}))
    path = tmp_path / "out.csv"
    ns = main.build_parser().parse_args(["assets", "export", "--site", "private", "--format",
                                        "cmdb", "--mapping", str(mapping), "--out", str(path)])
    engine.assets_job(ns, jobs.Job("assets"))
    with path.open(newline="") as stream:
        row, = csv.DictReader(stream)
        assert row == {"CI": registry["assets"][0]["asset_id"], "Equipment": "' =formula"}
    with pytest.raises(engine.EngineError):
        engine.assets_job(ns, jobs.Job("assets"))
    with pytest.raises(ValueError):
        sdk.project(registry, {"version": 1, "columns": {"Details": "evidence"}})


def test_stix_exports_no_identifiers_or_free_text(registry):
    bundle = sdk.stix(registry)
    obj, = bundle["objects"]
    assert obj["type"] == "vulnerability"
    assert obj["external_references"] == [{"source_name": "cve", "external_id": "CVE-2025-12345"}]
    for text in ("private", DEVICE["ip"], DEVICE["vendor"], "formula"):
        assert text not in json.dumps(bundle)


def test_triage_is_versioned_without_redefining_sdk_v1(tmp_path):
    from ot_recon.core import risk
    host = dict(DEVICE, type="PLC", ot_ports=[{"port": 502, "state": "open", "protocol": "Modbus"}])
    risk.assess_risk([host])
    identifier = assets.ingest("a", saved(tmp_path, "new", host))["observations"][0]["asset"]
    row, = assets.inspect("a", "timeline", identifier)["timeline"]
    assert row["score_model"] == risk.SCORE_MODEL and row["score"] == 75
    assert sdk.inventory("a")["assets"][0]["risk_score"] == 24
