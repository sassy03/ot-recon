import json

import pytest

from ot_recon.core import dispositions, evidence, history, risk

pytest.importorskip("flask")
from ot_recon.webapp.api import create_app

URL = "/api/dashboard/quality"
AUTH = {"X-OT-Token": "test"}


@pytest.fixture
def review(monkeypatch):
    monkeypatch.setattr(dispositions.runner, "current_user", lambda: "operator-a")
    risks = [dict(cve="CVE-example", finding="Check", severity="High", slot=0) for _ in range(2)]
    host = dict(ip="10.0.0.1", risks=risks, score_explanation=risk.score_explanation(risks))
    evidence.identify(host)
    path = history.save_snapshot([host, {"ip": "b", "risks": [{"finding": "Legacy"}]}])
    return path, create_app("test").test_client()


def read(pair):
    path, client = pair
    response = client.get(URL, query_string={"name": path.name}, headers=AUTH)
    assert response.status_code == 200
    return response.get_json()


def save(pair, identifier, headers=AUTH, **changes):
    path, client = pair
    payload = dict(id=identifier, revision=0, state="confirmed", note="  Verified locally  ")
    payload.update(changes)
    return client.post(URL + "/dispositions", query_string={"name": path.name, "token": "test"},
                       json=payload, headers=headers)


def test_occurrence_journal(review):
    path, _ = review
    original = path.read_bytes()
    data = read(review)
    assert not dispositions.DATABASE.exists()
    a, b, legacy = data["findings"]
    assert a["id"] != b["id"] and a["slot"] == "0"
    assert a["requested"] and data["pending"] == data["open_reviews"] == 2
    assert legacy["state"] == "unreviewed"
    response = save(review, a["id"])
    assert response.status_code == 201
    assert response.json["operator"] == "operator-a" and response.json["note"] == "Verified locally"
    assert "no-store" in response.headers["Cache-Control"]
    assert save(review, a["id"]).status_code == 409
    result = read((path, create_app("test").test_client()))
    assert result["pending"] == 2 and result["open_reviews"] == 1
    assert result["findings"][1] == b
    assert save(review, a["id"], revision=1, state="reopened").status_code == 201
    assert save(review, legacy["id"], state="needs_evidence").status_code == 201
    result = read(review)
    assert result["open_reviews"] == 3
    assert [e["state"] for e in result["findings"][0]["history"]] == ["confirmed", "reopened"]
    assert original == path.read_bytes()


def test_validation_and_snapshot_binding(review):
    path, client = review
    identifier = read(review)["findings"][0]["id"]
    assert save(review, identifier, headers={}).status_code == 401
    assert client.post(URL + "/dispositions", json={}).status_code == 401
    for change in (dict(state="verified"), dict(state="reopened"), dict(revision=True),
                   dict(note=" "), dict(note="x" * 2001), dict(operator="forged")):
        assert save(review, identifier, **change).status_code == 400
    assert not read(review)["findings"][0]["history"]
    assert save(review, identifier, state="false_positive").status_code == 201
    altered = json.loads(path.read_bytes())
    altered["hosts"][0]["risks"][0]["finding"] = "Changed"
    path.write_text(json.dumps(altered), encoding="utf-8")
    assert save(review, identifier, revision=1).status_code == 409
    assert not read(review)["findings"][0]["history"]
    assert save((path.with_name("unknown.json"), client), identifier).status_code == 404


def test_journal_failure_preserves_quality(review):
    identifier = read(review)["findings"][0]["id"]
    dispositions.DATABASE.write_bytes(b"invalid database")
    data = read(review)
    assert data["journal_error"] and "findings" not in data and data["pending"] == 2
    assert save(review, identifier).status_code == 503
