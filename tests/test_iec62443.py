"""Evidence alignment must not infer deployed controls from inventory gaps."""
from copy import deepcopy

import pytest

from ot_recon.core import iec62443 as iec, zones
from tests.test_zones import CONFIG, _flow

IP = "192.168.10.5"


def row(n, host=None, scan=None):
    return iec.assess([] if host is None else [dict(ip=IP, **host)], scan)["requirements"][n - 1]


def test_no_positive_claim_from_silence():
    out = iec.assess([])
    assert [r["status"] for r in out["requirements"]] == [iec.UNKNOWN] * 5 + [iec.MANUAL] * 2
    assert out["limitations"]
    assert row(1, {"coverage": {"status": "full"}})["status"] == iec.UNKNOWN


def test_exposed_services_are_context_only():
    host = {"services": [
        {"protocol": "HTTP", "state": "open", "port": 80, "authentication": "none", "category": "it"},
        {"protocol": "S7", "state": "open", "port": 102, "category": "ot"}]}
    assert row(1, host)["status"] == row(4, host)["status"] == iec.PARTIAL
    assert row(5, host)["status"] == iec.UNKNOWN
    host["services"][0]["state"] = "filtered"
    assert row(4, host)["status"] == iec.UNKNOWN


@pytest.mark.parametrize("value", ["Level 10", "Open", "Not Level 1", None])
def test_protection_requires_exact_evidence(value):
    assert row(2, {"keyswitch_mode": "RUN-P", "protection_level": value})["status"] == iec.UNKNOWN


def test_direct_protection_and_contradictory_reports():
    host = {"protection_level": "Level 1 (No Protection / Open)"}
    assert row(2, host)["status"] == iec.ADVERSE
    host["s7_current_protection"] = {"status": "reported", "raw_code": 2}
    assert row(2, host)["status"] == iec.UNKNOWN


def test_cve_applicability_and_identity_confidence():
    finding = dict(cve="CVE-2025-12345", severity="Critical", detection="external_unverified")
    host = {"firmware": "1.0", "risks": [finding]}
    assert row(3, host)["status"] == iec.PARTIAL
    finding["detection"] = "version_matched"
    assert row(3, host)["status"] == iec.ADVERSE
    host["identity_conflicts"] = {"model": ["A", "B"]}
    assert row(3, host)["status"] == iec.PARTIAL
    host["cve_applicability"] = [{"cve": finding["cve"], "status": "not_applicable"}]
    assert row(3, host)["status"] == iec.UNKNOWN


def test_conduit_violation_overrides_zero_score_and_unmatched_host():
    for hosts in ([{"ip": IP, "risk_score": 0}], []):
        scan = {}
        zones.annotate(hosts, scan, zones.load_policy(CONFIG), [_flow("192.168.20.2", IP, 502)])
        before = deepcopy((hosts, scan))
        result = iec.assess(hosts, scan)["requirements"][4]
        assert result["status"] == iec.ADVERSE
        assert result["affected_hosts"] == [IP]
        assert before == (hosts, scan)
    assert row(5, scan={"segmentation": {"violations": 1}})["status"] == iec.ADVERSE


def test_scope_and_partial_conduit_coverage():
    paths = [{"from": "A", "to": "B", "status": "reachability"}]
    scan = {"assurance": {"conduits": paths}}
    assert row(5, {}, scan)["status"] == iec.PARTIAL
    paths[0]["status"] = "traffic"
    assert row(5, {}, scan)["status"] == iec.SUPPORTING
    paths.append({"from": "B", "to": "C", "status": "insufficient_evidence"})
    assert row(5, {}, scan)["status"] == iec.PARTIAL
    assert row(5, {}, {"segmentation": {"flows_checked": 2, "violations": 0}})["status"] == iec.UNKNOWN
