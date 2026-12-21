import json

from ot_recon.core import evidence, history
from tests.test_comparison import ACTIVE, snapshot


def test_reproducibility_inputs_are_secret_free():
    manifest = evidence.assessment(ACTIVE, {"cve": {"api_key": "secret"}})
    assert manifest == evidence.assessment(ACTIVE, {})
    assert all(manifest["rules"].values()) and all(manifest["knowledge"].values())
    changed = evidence.assessment(ACTIVE, {"zones": {"lab": ["10.0.0.0/24"]}})
    assert manifest["policy"] != changed["policy"]
    before = snapshot(dict(ACTIVE, assessment=manifest))
    after = snapshot(dict(ACTIVE, assessment=changed), risks=[])
    delta = history.compare_snapshots(before, after)
    assert "Assessment policy changed." in delta["limitations"]
    assert "unverified_findings" in delta["host_changes"]["10.0.0.1"]


def test_wording_and_cve_order_do_not_define_finding():
    old = snapshot(risks=[{"finding": "Old", "cve": "A, B"}])
    new = snapshot(risks=[{"finding": "New", "cve": "B, A"}])
    for snap in (old, new):
        evidence.identify(snap["hosts"][0])
    assert not history.compare_snapshots(old, new)["host_changes"]
    assert "finding_id" in json.dumps(old)
