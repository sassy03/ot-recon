import json
import sqlite3
from pathlib import Path

import pytest

from ot_recon import main
from ot_recon.core import assets, dispositions, dossier, engine, evidence, fleet, history, jobs, report_pdf
from tests.test_assets import DEVICE
from tests.test_fleet import run


def linked(firmware="01", mode="passive", **fields):
    finding = dict(rule_id="zone.conduit", finding="Unapproved path", severity="High",
                   subject=["192.0.2.1", DEVICE["ip"], 443, "tcp"])
    host = dict(DEVICE, firmware=firmware, coverage={"status": "full", "gaps": []},
                risks=[finding], zone="Line", **fields)
    evidence.identify(host)
    path = history.save_snapshot([host], meta={"mode": mode})
    return assets.ingest("A", path, keep=0)["observations"][0], path


def test_projection_links_exact_site_and_review_without_mutation():
    row, path = linked()
    identifier = row["asset"]
    snapshot = history.load_current_snapshot(path)
    review, = dispositions.assessment(snapshot, path.name)["findings"]
    dispositions.record(snapshot, path.name, dict(id=review["id"], state="confirmed", revision=0, note="Checked"))
    assets.ingest("B", path)
    run("approve", "A", "--run", str(row["run"]), "--name", "gold", "--note", "reviewed")
    run("approve", "B", "--run", "2", "--name", "other", "--note", "checked")
    before = assets.DATABASE.read_bytes()
    result = run("dossier", "A", "--id", identifier)
    assert result["baselines"][0]["name"] == "gold" and len(result["baselines"]) == 1
    assert result["register"]["findings"][0]["technical"]["state"] == "confirmed"
    assert result["latest"]["communication"][0]["basis"] == "Captured traffic"
    assert result["latest"]["coverage"]["status"] == "full"
    assert before == assets.DATABASE.read_bytes()
    with pytest.raises(ValueError):
        dossier.read("B", identifier)
    run("revoke", "A", "--name", "gold", "--note", "replaced")
    path.unlink()
    second, _ = linked("02", "active")
    result = dossier.read("A", identifier)
    assert result["baselines"][0]["status"] == "revoked"
    assert result["timeline"][0]["communication"][0]["basis"] == "Captured traffic"
    assert result["latest"]["communication"][0]["basis"] == "Reachability"
    assert result["latest"]["observation"] == second["observation"]
    assert result["latest"]["events"][0]["field"] == "firmware"


def test_profile_changes_and_html_export(tmp_path):
    row, _ = linked(model="<script>bad()</script>")
    args = ["--id", row["asset"], "--observation", str(row["observation"]), "--note", "Verified"]
    run("profile", "A", *args, "--owner", "Plant <A>", "--reference", "Drawing <01>")
    run("profile", "A", *args, "--reference", "Drawing 02")
    target = tmp_path / "single.html"
    result = run("dossier", "A", "--id", row["asset"], "--out", str(target))
    assert result["profile"] == dict(owner="Plant <A>", references=["Drawing <01>", "Drawing 02"])
    page = target.read_text(encoding="utf8")
    assert "<script>" not in page and "&lt;script&gt;" in page and "Plant &lt;A&gt;" in page
    assert "Captured traffic" in page and "default-src 'none'" in page and "Drawing 02" in page
    with pytest.raises(engine.EngineError):
        run("dossier", "A", "--id", row["asset"], "--out", str(target))
    with pytest.raises(engine.EngineError):
        run("profile", "A", *args)
    linked("02", model="<script>bad()</script>")
    with pytest.raises(engine.EngineError, match="Refresh"):
        run("profile", "A", *args, "--owner", "stale")


def test_ambiguous_replacement_and_unlink():
    row, _ = linked()
    identifier = row["asset"]
    second = history.save_snapshot([dict(DEVICE, serial_number="002")])
    candidate, = assets.ingest("A", second)["observations"]
    result = dossier.read("A", identifier)
    assert result["related"][0]["linked"] is None
    assert result["related"][0]["reason"] == "possible_replacement"
    assert result["observations"] == 1
    new = assets.decide("A", "separate", observation=candidate["observation"], note="New hardware")
    assert dossier.read("A", identifier)["related"][0]["linked"] == new["id"]
    assets.decide("A", "unlink", identifier, row["observation"], "Correction")
    result = dossier.read("A", identifier)
    assert result["status"] == "unlinked" and not result["timeline"] and not result["register"]["findings"]


def test_damaged_sources_do_not_create_claims():
    row, _ = linked()
    run("approve", "A", "--run", "1", "--name", "gold", "--note", "checked")
    with sqlite3.connect(fleet.review_database("A")) as db:
        db.execute("UPDATE baselines SET snapshot=?", (json.dumps({"hosts": []}),))
    db.close()
    with assets.registry("A") as db:
        db.execute("UPDATE archives SET payload=?", (b"damaged",))
    result = dossier.read("A", row["asset"])
    assert not result["baselines"] and "communication" not in result["latest"]
    assert result["latest"]["coverage"]["status"] == "full"
    assert any("verified archive" in message for message in result["warnings"])
    assert any("baseline records" in message for message in result["warnings"])


def test_one_pdf_artifact_per_export(monkeypatch):
    row, _ = linked()
    def fake(documents):
        (title, html), = documents
        assert title == "OT-Recon Asset Dossier" and row["asset"] in html
        return [b"%PDF-synthetic"]
    monkeypatch.setattr(report_pdf, "_print_documents", fake)
    args = main.build_parser().parse_args(["assets", "dossier", "--site", "A", "--id", row["asset"],
                                           "--dossier-format", "pdf"])
    for suffix in ("", "_1"):
        job = jobs.Job("assets")
        result = engine.assets_job(args, job)
        assert job.artifacts == result.artifacts
        artifact, = job.artifacts
        assert artifact["kind"] == "pdf" and artifact["path"].endswith("dossier" + suffix + ".pdf")
        assert Path(artifact["path"]).read_bytes() == b"%PDF-synthetic"


def test_registry_endpoint_is_opt_in_and_site_bound():
    pytest.importorskip("flask")
    from ot_recon.webapp.api import create_app
    row, _ = linked()
    client = create_app("test").test_client()
    url = "/api/registry?site=A&id=" + row["asset"]
    auth = {"X-OT-Token": "test"}
    assert client.get(url + "&view=360").status_code == 401
    assert "profile" not in client.get(url, headers=auth).json
    assert client.get(url + "&view=360", headers=auth).json == dossier.read("A", row["asset"])
    with assets.registry("A") as db:
        db.execute("DROP TABLE assessments")
    before = assets.DATABASE.read_bytes()
    assert client.get(url + "&view=360", headers=auth).json["register"] is None
    assert before == assets.DATABASE.read_bytes()
