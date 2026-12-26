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


def assessment(day, *, site="north", firmware="1", serial="001", severity="High",
               rule=None, extra=False, duplicate=False, policy="p", absent=False, conflict=False):
    risks = [dict(rule_id=rule, finding="Review", severity=severity, cve="CVE-example", slot=0)]
    if duplicate:
        risks.append(dict(risks[0]))
    if extra:
        risks.insert(0, dict(rule_id="unrelated", finding="Other", severity="Low", detection="observed"))
    host = dict(ip="10.0.0.1", vendor="OEM", serial_number=serial, firmware=firmware,
                coverage={"status": "full", "gaps": []}, risks=[] if absent else risks,
                identity_evidence={"serial_number": [dict(kind="observed", value=serial,
                                                          source="device", count=day, first_seen=str(day))]},
                identity_conflicts={"model": ["a", "b"]} if conflict else {},
                score_explanation=risk.score_explanation([] if absent else risks))
    evidence.identify(host)
    path = history.save_snapshot([host], meta=dict(site_configuration={"name": site}, mode="active",
                                 target="10.0.0.0/24", finished=f"2026-03-{day:02d}T00:00:00Z",
                                 assessment={"policy": policy}))
    return path, create_app("test").test_client()


def decide(pair, state="false_positive", **changes):
    row = read(pair)["findings"][-1]
    return save(pair, row["id"], state=state, **changes)


def test_inherited_review_is_virtual_and_can_be_reopened():
    new = assessment(2, extra=True)
    old = assessment(1)
    assert decide(old).status_code == 201
    original = dispositions.DATABASE.read_bytes()
    data = read(new)
    assert data["open_reviews"] == 0 and data["pending"] == 1
    row = data["findings"][1]
    assert row["state"] == "false_positive" and row["history"] == []
    assert row["carry"]["source"]["snapshot"] == old[0].name
    assert not row["carry"]["reasons"]
    assert original == dispositions.DATABASE.read_bytes()
    assert decide(new, "reopened", basis=row["carry"]["token"]).status_code == 201
    assert read(new)["findings"][1]["state"] == "reopened"
    assert read(old)["findings"][0]["state"] == "false_positive"
    assert read(assessment(3))["findings"][0]["state"] == "reopened"


@pytest.mark.parametrize("changes,reason", [
    ({"firmware": "2"}, "firmware"), ({"severity": "Low"}, "finding evidence"),
    ({"policy": "q"}, "policy"), ({"conflict": True}, "Conflicting"),
    ({"absent": True}, "absent"), ({"duplicate": True}, "ambiguous")])
def test_changes_never_silently_reclose(changes, reason):
    assert decide(assessment(1)).status_code == 201
    middle = assessment(2, **changes)
    latest = assessment(3)
    if not changes.get("absent") and not changes.get("duplicate"):
        assert read(middle)["findings"][0]["state"] == "reopened"
    row = read(latest)["findings"][0]
    assert row["state"] == "reopened"
    assert reason in " ".join(row["carry"]["reasons"])


@pytest.mark.parametrize("changes", [{"site": "south"}, {"serial": "002"}, {"serial": ""},
                                    {"duplicate": True}])
def test_unrelated_or_ambiguous_never_inherits(changes):
    assert decide(assessment(1)).status_code == 201
    assert all("carry" not in row for row in read(assessment(2, **changes))["findings"])


def test_prior_revision_and_local_override():
    first, last = assessment(1), assessment(2)
    assert decide(first).status_code == 201
    token = read(last)["findings"][0]["carry"]["token"]
    assert decide(first, "needs_evidence", revision=1).status_code == 201
    assert decide(last, basis=token).status_code == 409
    current = read(last)["findings"][0]
    assert current["state"] == "needs_evidence"
    assert decide(last, "confirmed", basis=current["carry"]["token"]).status_code == 201
    assert decide(first, "not_applicable", revision=2).status_code == 201
    assert read(last)["findings"][0]["state"] == "confirmed"
    assert read(assessment(3))["findings"][0]["state"] == "confirmed"


def test_scope_order_and_retention():
    first = assessment(1)
    assert decide(first, "confirmed").status_code == 201
    second = assessment(2)
    assert read(second)["findings"][0]["state"] == "confirmed"
    first[0].unlink()
    assert read(second)["findings"][0]["state"] == "pending"
    assert decide(second).status_code == 201
    simultaneous = assessment(2)
    result = read(simultaneous)
    assert result["carry_warning"] and result["findings"][0]["state"] == "pending"


def test_related_evidence_and_unrelated_cves():
    def patch(pair, **values):
        path = pair[0]
        content = json.loads(path.read_bytes())
        host = content["hosts"][0]
        host.update(values)
        host["risks"][0]["related_ports"] = [502]
        path.write_text(json.dumps(content), encoding="utf-8")
        return pair

    first = patch(assessment(1))
    assert decide(first, "not_applicable").status_code == 201
    other = patch(assessment(2), cve_applicability=[{"cve": "CVE-other", "status": "confirmed"}],
                  services=[{"port": 123}])
    assert read(other)["findings"][0]["state"] == "not_applicable"
    changed = patch(assessment(3), cve_applicability=[{"cve": "CVE-example", "status": "confirmed"}],
                    services=[{"port": 502}])
    row = read(changed)["findings"][0]
    assert row["state"] == "reopened"
    assert set(row["carry"]["reasons"]) == {"Changed related services", "Changed applicability"}
