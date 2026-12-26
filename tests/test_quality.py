from copy import deepcopy

import pytest

from ot_recon.core import history, identity, quality, risk


def test_mixed_history():
    host = dict(ip="a", vendor="ACME", model="Pump", firmware="unknown", serial_number="007",
                coverage={"status": "full", "gaps": []})
    obs = identity.Observations()
    obs.record("packet", dict(vendor="Acme", model="Pump", serial_number="007"), "", inferred={"model"})
    obs.record("inventory", dict(serial_number="7"), "")
    obs.attach(host)
    snapshot = dict(hosts=[host, dict(ip="b", model="Pump", coverage={"status": "n/a"}), dict(ip="c")])
    original = deepcopy(snapshot)
    data = quality.assess(snapshot)
    assert snapshot == original
    assert data["coverage"] == {"full": 1, "partial": 0, "limited": 0, "n/a": 1, "unknown": 1}
    assert data["incomplete_reviews"] == 3 and not data["scan_coverage_recorded"]
    assert data["conflicted_hosts"] == 1
    assert all(sum(row.values()) == 3 for row in data["matrix"].values())
    for field, state in zip(quality.FIELDS, ("observed", "inferred", "missing", "conflict", "missing")):
        assert data["assets"][0]["attributes"][field]["state"] == state
    assert data["matrix"]["model"]["recorded"] == 1
    assert quality.assess({"hosts": []})["pending"] == 0


def test_quality_signals():
    host = dict(vendor="B&R Automation (unconfirmed)", protocol_evidence={"X": {"counts": {"conflicting": 2}}},
                identity_conflicts={"device_type": ["A", "B"]},
                component_inventory=dict(version=1, unresolved=["Runtime"], truncated=True, items=[
                    dict(id="cpu", kind="cpu", fields={}, conflicts={"model": ["X", "Y"]},
                         sources=[{"source": "inventory", "fields": {}}])]),
                coverage={"status": "partial", "gaps": ["Timeout"],
                          "checks": [{"check": "Device identity", "status": "failed", "raw": "secret"}]})
    scan = dict(passive={"quality": {"warnings": ["Dropped", "Short"]}},
                coverage={"gaps": ["Capture quality: Short"]})
    data = quality.assess(dict(scan=scan, hosts=[host]))
    assert data["gaps"] == ["Capture quality: Short", "Capture quality: Dropped"]
    asset = data["assets"][0]
    assert asset["attributes"]["vendor"]["state"] == "inferred"
    assert asset["conflicts"]["cpu / cpu / model"] == ["X", "Y"]
    assert asset["checks"] == [{"check": "Device identity", "status": "failed", "detail": ""}]
    assert len(asset["conflicts"]) == 3 and data["conflicted_hosts"] == 1
    assert asset["gaps"] == ["Timeout", "Unresolved component: Runtime", "Component evidence truncated."]


def test_saved_queue_only():
    risks = [dict(source="local_db", impact="High", severity="Info", cve="CVE-test", finding="Check"),
             dict(source="segmentation", severity="Low", finding="Separate")]
    explanation = risk.score_explanation(risks)
    host = dict(risks=risks, score_explanation=explanation)
    result = quality.assess(dict(hosts=[host]))
    assert result["pending"] == 1 and result["incomplete_reviews"] == 0
    review, = result["assets"][0]["reviews"]
    assert review["finding"] == "Check" and review["severity"] == "High" and review["reason"]
    risks.reverse()
    assert quality.assess(dict(hosts=[host]))["assets"][0]["reviews"][0]["finding"] == ""
    explanation["contributions"][0]["index"] = -1
    explanation["review_count"] = 2
    result = quality.assess(dict(hosts=[host]))
    assert result["incomplete_reviews"] == 1 and not result["assets"][0]["reviews"][0]["finding"]


def test_dashboard_quality():
    pytest.importorskip("flask")
    from ot_recon.webapp.api import create_app

    client = create_app("test").test_client()
    path = history.save_snapshot([dict(ip="a", raw="private")])
    url = "/api/dashboard/quality"
    headers = {"X-OT-Token": "test"}
    assert client.get(url).status_code in (401, 403)
    assert client.get(url, query_string={"name": "../" + path.name}, headers=headers).status_code == 404
    original = path.read_bytes()
    response = client.get(url, query_string={"name": path.name}, headers=headers)
    assert response.get_json()["coverage"]["unknown"] == 1
    assert b"private" not in response.data and "no-store" in response.headers["Cache-Control"]
    assert path.read_bytes() == original
    path.write_text("{", encoding="utf-8")
    assert client.get(url, query_string={"name": path.name}, headers=headers).status_code == 422
