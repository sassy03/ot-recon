import pytest

from ot_recon.core import assets, reviews, remediation
from tests.test_reviews import decide, pair, verdict
from tests.test_remediation import ingest, decision

pytest.importorskip("flask")
from ot_recon.webapp.api import create_app


@pytest.fixture
def client():
    return create_app("test").test_client()


def get(client, endpoint="reviews", **query):
    response = client.get("/api/governance/" + endpoint, query_string=query,
                          headers={"X-OT-Token": "test"})
    assert "no-store" in response.headers["Cache-Control"]
    return response


def test_read_only_endpoints(client):
    for route in ("reviews", "remediation"):
        assert client.get("/api/governance/" + route).status_code == 401
        assert client.post("/api/governance/" + route, headers={"X-OT-Token": "test"}).status_code == 405
    assert get(client).json == {"baselines": []}
    assert get(client, snapshot="test").status_code == 400
    assert get(client, "remediation").status_code == 400
    assert not reviews.DATABASE.exists() and not assets.DATABASE.exists()


def test_review_round_trip(client, pair):
    window = decide("window")
    query = dict(name="line1", snapshot=pair.name)
    expected = verdict(pair)
    before = reviews.DATABASE.read_bytes()
    assert get(client).json["baselines"][0]["name"] == "line1"
    data = get(client, **query).json
    assert reviews.DATABASE.read_bytes() == before
    drift = data["comparison"]["reviewed_drift"]
    assert drift == expected
    assert drift["review"]["pending"] == 1
    event, = drift["events"]
    assert event["maintenance"] == "inside"
    assert event["window_ids"] == [window["id"]]
    decide("ack", snapshot=pair, event=event["event_id"])
    decide("cancel", window_id=window["id"])
    data = get(client, **query).json
    assert not data["windows"]
    reviewed = data["comparison"]["reviewed_drift"]
    assert reviewed["review"]["acknowledged"] == 1
    assert reviewed["events"][0]["maintenance"] == "no_window"
    assert reviewed["events"][0]["acknowledgement"]["maintenance"] == "inside"
    decide("reopen", snapshot=pair, event=event["event_id"])
    assert get(client, **query).json["comparison"]["reviewed_drift"]["review"]["pending"] == 1
    decide("revoke")
    assert get(client, **query).status_code == 422
    assert get(client, name="line1").json["history"][-1]["action"] == "revoke"


def test_review_rejects_unlisted_sources(client, pair):
    for name in (str(pair), "../" + pair.name, "missing.json"):
        assert get(client, name="line1", snapshot=name).status_code == 404
    assert get(client, name="unknown").status_code == 404


def test_remediation_boundaries_and_site_isolation(client, monkeypatch):
    asset = ingest()["asset"]
    end = "2026-07-01T02:00:00+02:00"
    monkeypatch.setattr(remediation, "now", lambda: "2026-05-31T23:59:59.999999999Z")
    decision(asset, 1, "accepted", "--until", end)
    assert get(client, "remediation", site="other").status_code == 404
    before = assets.DATABASE.read_bytes()
    def report():
        return get(client, "remediation", site="default").json
    assert not report()["findings"][0]["expiring"]
    monkeypatch.setattr(remediation, "now", lambda: "2026-06-01T00:00:00Z")
    row, = report()["findings"]
    assert row["expiring"] and row["owner"] == "engineering"
    assert report()["journal"][0]["detail"]["note"] == "WO-42"
    monkeypatch.setattr(remediation, "now", lambda: end)
    expired, = report()["findings"]
    assert expired["state"] == "expired" and not expired["expiring"]
    assert before == assets.DATABASE.read_bytes()
    ingest(False, coverage="limited")
    assert not report()["findings"][0]["verification_supported"]
    ingest(False)
    ready, = report()["findings"]
    assert ready["verification_supported"] and ready["observation"] == 3
    assert ready["last_observed"] == 1
