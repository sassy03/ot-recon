from types import SimpleNamespace

import pytest

from ot_recon.core import assets, remediation
from tests.test_assets import DEVICE, saved

pytest.importorskip("flask")
from ot_recon.webapp.api import create_app

URL = "/api/registry"


@pytest.fixture
def client():
    return create_app("test").test_client()


def get(client, **params):
    return client.get(URL, query_string=params, headers={"X-OT-Token": "test"})


def test_empty_and_unavailable_registry(client):
    assert client.get(URL).status_code == 401
    assert get(client).json == {"sites": []}
    assert get(client, id="ASSET-000001").status_code == 400
    assert get(client, site="missing").status_code == 404
    assert not assets.DATABASE.exists()
    assets.DATABASE.write_bytes(b"broken")
    assert get(client).status_code == 503


def test_registry_projection_and_isolation(client, tmp_path):
    host = dict(DEVICE, firmware="01", protocol_evidence={"s7": {"counts": {"ok": 1}}},
                risks=[{"finding": "Example", "severity": "High"}])
    path = saved(tmp_path, "one", host)
    identifier = assets.ingest("a", path)["observations"][0]["asset"]
    assets.ingest("b", path)
    assets.ingest("a", saved(tmp_path, "two", dict(host, firmware="02")))
    assets.decide("a", "retire", identifier, note="decommissioned")
    before = assets.DATABASE.read_bytes()
    assert [r["site"] for r in get(client).json["sites"]] == ["a", "b"]
    assert get(client, site="b", id=identifier).status_code == 404
    assert get(client, site="../a").status_code == 404
    row, = get(client, site="a").json["assets"]
    assert row["status"] == "retired" and row["firmware"] == "02"
    assert row["protocols"] == ["s7"] and row["observations"] == 2
    detail = get(client, site="a", id=identifier).json
    assert assets.DATABASE.read_bytes() == before
    register = detail.pop("register")
    assert detail == assets.inspect("a", "timeline", identifier)
    assert register == remediation.execute(SimpleNamespace(site="a", action="risks", id=identifier))
    assert register["findings"][0]["detail"]["finding"] == "Example"
    assert detail["journal"][-1]["detail"]["note"] == "decommissioned"


def test_conflict_history_and_unresolved(client, tmp_path):
    identifier = assets.ingest("a", saved(tmp_path, "one", DEVICE))["observations"][0]["asset"]
    conflict = dict(DEVICE, identity_conflicts={"serial_number": ["001", "002"]})
    assets.ingest("a", saved(tmp_path, "two", conflict))
    assets.ingest("a", saved(tmp_path, "three", {"ip": DEVICE["ip"]}))
    result = get(client, site="a").json
    disputed, = result["conflicts"]
    assert disputed["candidates"] == [identifier] and len(result["pending"]) == 2
    assets.decide("a", "confirm", identifier, disputed["observation"], "resolved")
    result = get(client, site="a").json
    assert result["conflicts"][0]["asset"] == identifier
    assert len(result["pending"]) == 1
    assert result["pending"][0]["reason"] == "insufficient_identity"


def test_read_legacy_registry_without_migration(client, tmp_path):
    row, = assets.ingest("a", saved(tmp_path, "old", DEVICE))["observations"]
    with assets.registry("a") as db:
        db.execute("DROP TABLE assessments")
    before = assets.DATABASE.read_bytes()
    detail = get(client, site="a", id=row["asset"]).json
    assert detail["register"] is None and detail["timeline"][0]["score"] is None
    assert assets.DATABASE.read_bytes() == before
