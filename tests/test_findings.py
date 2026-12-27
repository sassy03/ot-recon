import json

import pytest

from ot_recon.core import assets, evidence, history, remediation
from tests.test_assets import DEVICE
from tests.test_remediation import ingest, run

pytest.importorskip("flask")
from ot_recon.webapp.api import create_app

URL = "/api/dashboard/findings"
AUTH = {"X-OT-Token": "test"}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(remediation, "now", lambda: "2026-07-01T00:00:00Z")
    return create_app("test").test_client()


def read(client, **query):
    response = client.get(URL, headers=AUTH, query_string=query or {"site": "default"})
    assert response.status_code == 200, response.json
    return response.json["rows"]


def save(client, row, **changes):
    payload = dict(site=row["site"], id=row["asset"], observation=row["observation"], finding=row["finding"],
                   revision=row["revision"], owner="Engineering", state="planned", note="WO-123")
    payload.update(changes)
    return client.post(URL + "/remediation", headers=AUTH, json=payload)


def test_independent_decisions_and_deadlines(client):
    asset = ingest()["asset"]
    row, = read(client)
    assert row["technical"]["state"] == "unreviewed"
    assert save(client, row, due="2026-07-01T02:00+02:00").status_code == 201
    assert save(client, row).status_code == 409
    review = client.post("/api/dashboard/quality/dispositions", headers=AUTH,
                         query_string={"name": row["snapshot"]},
                         json=dict(id=row["technical"]["id"], revision=0, state="confirmed", note="confirmed"))
    assert review.status_code == 201
    row, = read(client)
    assert row["overdue"] and row["technical"]["state"] == "confirmed"
    assert save(client, row, state="accepted", until="2026-08-01T00:00Z").status_code == 201
    row, = read(client)
    assert row["acceptance_state"] == "active" and row["work_state"] == "planned" and row["overdue"]
    assert row["technical"]["state"] == "confirmed" and row["detail"]["severity"] == "High"
    assert len(row["history"]) == 2
    assert save(client, row, state="verified").status_code == 400
    assert save(client, row, due="bad").status_code == 400
    assert save(client, row, state="accepted", until="2026-07-01T00:00Z").status_code == 400
    assert run("risks", asset)["findings"][0]["state"] == "accepted"


def test_closure_and_recurrence(client):
    ingest()
    original, = read(client)
    ingest(False, mode="passive")
    assert save(client, original).status_code == 409
    previous, = read(client)
    assert not previous["verification_supported"]
    ingest(False)
    absent, = read(client)
    assert absent["technical"]["id"] == original["technical"]["id"]
    assert not absent["present"] and absent["verification_supported"]
    assert save(client, absent, state="verified").status_code == 201
    ingest(finished="2026-06-02T00:00:00Z")
    again, = read(client)
    assert again["present"] and again["work_state"] == "reopened"
    assert again["technical"]["id"] != original["technical"]["id"]


def test_cli_deadline_and_independent_acceptance(client, monkeypatch):
    asset = ingest()["asset"]
    row, = read(client)
    assert save(client, row, state="accepted", until="2026-07-03T00:00Z").status_code == 201
    run("disposition", asset, "--observation", str(row["observation"]), "--finding", row["finding"],
        "--state", "controlled", "--owner", "Maintenance", "--note", "Reviewed control",
        "--due", "2026-07-02T00:00Z")
    row, = read(client)
    assert row["work_state"] == "controlled" and not row["overdue"]
    assert row["acceptance_state"] == "active" and row["acceptance"]["owner"] == "Engineering"
    ingest(finished="2026-07-02T00:00:00Z")
    assert read(client)[0]["acceptance_state"] == "review_required"
    monkeypatch.setattr(remediation, "now", lambda: "2026-07-03T00:00Z")
    row, = read(client)
    assert row["acceptance_state"] == "expired" and row["overdue"]
    assert row["work"]["owner"] == "Maintenance"


def test_legacy_snapshot_without_registry_or_rule_id(client):
    path = history.save_snapshot([dict(DEVICE, risks=[{"finding": "Legacy"}])])
    saved = path.read_bytes()
    initial, = read(client, name=path.name)
    assets.ingest("default", path)
    linked, = read(client)
    assert linked["technical"]["id"] == initial["technical"]["id"]
    assert linked["completeness"] == "unknown" and path.read_bytes() == saved


def test_content_and_site_boundaries(client):
    ingest()
    path, = history.list_snapshots()
    assets.ingest("another", path)
    row, = read(client)
    other, = read(client, site="another")
    assert save(client, row, site="another", id=other["asset"], observation=other["observation"]).status_code == 409
    assert save(client, row).status_code == 201
    assert read(client, site="another")[0]["work_state"] == "observed"
    content = json.loads(path.read_text())
    content["hosts"][0]["firmware"] = "different"
    path.write_text(json.dumps(content))
    assert read(client)[0]["technical"] is None
    path.unlink()
    retained, = read(client)
    assert retained["technical"] is None and retained["work_state"] == "planned"


def test_duplicates_remain_distinct_in_snapshot(client):
    risk = dict(rule_id="same", finding="duplicate", severity="Low")
    host = dict(DEVICE, risks=[risk, risk.copy()])
    evidence.identify(host)
    path = history.save_snapshot([host])
    rows = read(client, name=path.name)
    assert len({row["technical"]["id"] for row in rows}) == 2
    assert not assets.DATABASE.exists()
    assets.ingest("default", path)
    group, = read(client)
    assert group["technical"] is None and group["occurrences"] == 2
    assert save(client, group).status_code == 400


def test_access_and_invalid_input(client):
    assert client.get(URL).status_code == 401
    assert client.get(URL, headers=AUTH).status_code == 400
    assert client.get(URL + "?name=../other.json", headers=AUTH).status_code == 404
    assert client.post(URL + "/remediation?token=test", json={}).status_code == 401
    assert client.post(URL + "/remediation", headers=AUTH, json={}).status_code == 400
    assert not assets.DATABASE.exists()
