import yaml
import pytest

from ot_recon.core import cve as cve_module
from ot_recon.core import applicability


TEST_DB = {
    "siemens": [
        {
            "id": "TEST-CVE-1",
            "title": "S7-1500 firmware issue",
            "match": {"model_contains": ["S7-1500"], "firmware_lt": "1.5.0"},
            "severity": "High",
            "advisory": "https://example.com/1",
        },
    ],
    "br": [
        {
            "id": "TEST-CVE-2",
            "title": "SNMP issue",
            "match": {"requires_port": 161},
            "severity": "Critical",
            "advisory": None,
        },
        {
            "id": "TEST-CVE-3",
            "also": ["TEST-CVE-3B"],
            "title": "SDM issue",
            "match": {"requires_evidence": "System Diagnostics Manager",
                      "firmware_lt": "6.4"},
            "severity": "High",
            "advisory": None,
        },
    ],
}


@pytest.fixture
def isolated_db(tmp_path, monkeypatch):
    path = tmp_path / "applicability_db.yaml"
    path.write_text(yaml.safe_dump(TEST_DB))
    monkeypatch.setattr(cve_module, "CVE_DB_YAML", path)
    return path


def _host(**kwargs):
    host = {
        "ip": "10.0.0.1",
        "vendor": "Siemens",
        "model": "S7-1500",
        "firmware": "1.2.0",
        "evidence": [],
        "ot_ports": [],
    }
    host.update(kwargs)
    return host


def _only(results, cve_id):
    matches = [r for r in results if r["cve"] == cve_id]
    assert len(matches) == 1
    return matches[0]


# --- status aggregation ---

def test_confirmed_when_every_precondition_is_met(isolated_db):
    result = _only(applicability.assess_host(_host()), "TEST-CVE-1")

    assert result["status"] == "confirmed"
    assert result["confidence"] == "high"
    assert result["applicable"] is True
    assert result["worth_testing"] is True
    assert result["missing"] == []
    assert {p["name"] for p in result["preconditions"]} == {"vendor", "model", "firmware"}


def test_patched_firmware_is_not_applicable(isolated_db):
    result = _only(applicability.assess_host(_host(firmware="2.0.0")), "TEST-CVE-1")

    assert result["status"] == "not_applicable"
    assert result["applicable"] is False
    fw = next(p for p in result["preconditions"] if p["name"] == "firmware")
    assert fw["result"] == "unmet"


def test_unknown_firmware_is_likely_not_confirmed(isolated_db):
    result = _only(applicability.assess_host(_host(firmware=None)), "TEST-CVE-1")

    assert result["status"] == "likely"
    assert result["confidence"] == "medium"
    assert result["applicable"] is True
    assert [p["name"] for p in result["missing"]] == ["firmware"]


def test_model_mismatch_is_not_applicable(isolated_db):
    result = _only(applicability.assess_host(_host(model="S7-1200")), "TEST-CVE-1")

    assert result["status"] == "not_applicable"
    model = next(p for p in result["preconditions"] if p["name"] == "model")
    assert model["result"] == "unmet"


def test_missing_model_is_unknown_not_a_match(isolated_db):
    result = _only(
        applicability.assess_host(_host(model=None, evidence=[])),
        "TEST-CVE-1",
    )

    assert result["status"] in ("possible", "unknown")
    assert result["applicable"] is False


def test_generic_evidence_is_not_model_identity(isolated_db):
    # An HTTP title is evidence, but it does not identify the product, so a
    # model-gated rule must be "possible/unknown", never "not_applicable".
    result = _only(
        applicability.assess_host(_host(model=None, firmware=None,
                                        evidence=["Title: 404 Not Found"])),
        "TEST-CVE-1",
    )

    assert result["status"] in ("possible", "unknown")
    assert result["applicable"] is False
    model = next(p for p in result["preconditions"] if p["name"] == "model")
    assert model["result"] == "unknown"


# --- port / evidence rules ---

def test_required_port_open_is_confirmed(isolated_db):
    host = _host(vendor="B&R Automation", model=None, firmware=None,
                 ot_ports=[{"port": 161, "state": "open"}])
    result = _only(applicability.assess_host(host), "TEST-CVE-2")

    assert result["status"] == "confirmed"
    assert result["applicable"] is True


def test_required_port_closed_is_not_applicable(isolated_db):
    host = _host(vendor="B&R Automation", model=None, firmware=None,
                 ot_ports=[{"port": 161, "state": "filtered"}])
    result = _only(applicability.assess_host(host), "TEST-CVE-2")

    assert result["status"] == "not_applicable"


def test_evidence_rule_met_but_firmware_unknown_is_likely(isolated_db):
    host = _host(
        vendor="B&R Automation", model=None, firmware=None,
        evidence=["System Diagnostics Manager (SDM) confirmed on port 80"],
    )
    result = _only(applicability.assess_host(host), "TEST-CVE-3")

    assert result["status"] == "likely"
    assert [p["name"] for p in result["missing"]] == ["firmware"]


def test_evidence_rule_absent_is_not_applicable(isolated_db):
    host = _host(vendor="B&R Automation", model=None, firmware="6.0",
                 evidence=[])
    result = _only(applicability.assess_host(host), "TEST-CVE-3")

    assert result["status"] == "not_applicable"


# --- single-CVE lookup across vendor sections ---

def test_assess_cve_finds_alias(isolated_db):
    host = _host(vendor="B&R Automation", model=None, firmware="6.0",
                 evidence=["System Diagnostics Manager (SDM) confirmed on port 80"])
    results = applicability.assess_cve(host, "TEST-CVE-3B")

    assert len(results) == 1
    assert results[0]["cve"] == "TEST-CVE-3"
    assert results[0]["status"] == "confirmed"


def test_assess_cve_reports_vendor_mismatch_as_not_applicable(isolated_db):
    # A Siemens host asked about a B&R rule: honest "not applicable", not
    # a silent skip.
    results = applicability.assess_cve(_host(), "TEST-CVE-2")

    assert len(results) == 1
    assert results[0]["status"] == "not_applicable"
    vendor = next(p for p in results[0]["preconditions"] if p["name"] == "vendor")
    assert vendor["result"] == "unmet"


def test_assess_cve_unknown_id_returns_empty(isolated_db):
    assert applicability.assess_cve(_host(), "CVE-0000-0000") == []


def test_assess_host_without_vendor_returns_empty(isolated_db):
    assert applicability.assess_host(_host(vendor=None)) == []
    assert applicability.assess_host(_host(vendor="Acme")) == []


# --- annotate / summarize ---

def test_annotate_attaches_results(isolated_db):
    data = [_host(), _host(vendor=None)]
    out = applicability.annotate(data)

    assert out is data
    assert len(data[0]["cve_applicability"]) == 1
    assert data[1]["cve_applicability"] == []


def test_summarize_lists_missing_preconditions(isolated_db):
    result = _only(applicability.assess_host(_host(firmware=None)), "TEST-CVE-1")
    line = applicability.summarize(result)

    assert "TEST-CVE-1" in line and "likely" in line
    assert "firmware" in line


# --- PoC target gate ---

@pytest.mark.parametrize("target,expected", [
    ("10.0.0.5", True),
    ("192.168.1.10", True),
    ("127.0.0.1", True),
    ("172.16.0.1", True),
    ("8.8.8.8", False),
    ("10.0.0.0/24", False),
    ("10.0.0.1-20", False),
    ("example.com", False),
    ("", False),
])
def test_target_is_single_private_host(target, expected):
    assert applicability.target_is_single_private_host(target) is expected


@pytest.mark.parametrize("state,check,result,expected", [
    ("confirmed", "model", "unknown", "inconsistent"),
    ("not_applicable", "port", "unmet", "cannot establish exclusion"),
    ("likely", "firmware", "unknown", "unresolved"),
    ("not_applicable", "model", "unmet", "Outside this recorded rule"),
])
def test_explain_saved_verdict_without_reclassifying(state, check, result, expected):
    row = {"status": state, "preconditions": [{"name": check, "result": result}]}
    assert expected in applicability.rule_basis(row)
    assert row["status"] == state
