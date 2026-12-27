from ot_recon.core.risk import assess_risk, _highest_severity, SEVERITY_ORDER
from ot_recon.core.vendors import BR_CONFIRMED, BR_UNCONFIRMED
import pytest


def _host(ports, evidence=None, vendor=None):
    return {
        "ip": "10.0.0.1",
        "ot_ports": ports,
        "evidence": evidence or [],
        "vendor": vendor,
        "model": None,
        "firmware": None,
    }


def test_modbus_exposed_is_high_severity():
    host = _host([{"port": 502, "state": "open", "protocol": "Modbus"}])
    result = assess_risk([host])[0]

    findings = [f["finding"] for f in result["risks"]]
    assert any("Modbus exposed" in f for f in findings)
    modbus_finding = next(f for f in result["risks"] if "Modbus exposed" in f["finding"])
    assert modbus_finding["severity"] == "High"


def test_filtered_ports_do_not_trigger_open_risk():
    """A 'filtered' Modbus port should not be flagged as 'exposed' the same
    way an 'open' one is."""

    host = _host([{"port": 502, "state": "filtered", "protocol": "Modbus"}])
    result = assess_risk([host])[0]

    findings = [f["finding"] for f in result["risks"]]
    assert not any("Modbus exposed" in f for f in findings)


def test_br_safedesigner_is_critical():
    host = _host(
        [{"port": 50000, "state": "open", "protocol": "B&R SafeDESIGNER"}],
        vendor=BR_CONFIRMED,
    )
    result = assess_risk([host])[0]

    finding = next(f for f in result["risks"] if "SafeDESIGNER" in f["finding"])
    assert finding["severity"] == "Critical"
    assert finding["detection"] == "observed"


def test_br_multiple_safedesigner_ports_dont_collapse():
    """Regression: risk.py used to key open-state by protocol *name*, so
    two ports sharing a protocol label (e.g. two SafeDESIGNER ports) could
    have an 'open' state masked by a later 'filtered' entry for the same
    name. Now tracked per-port."""

    host = _host([
        {"port": 50000, "state": "open", "protocol": "B&R SafeDESIGNER"},
        {"port": 51000, "state": "filtered", "protocol": "B&R SafeDESIGNER"},
    ], vendor=BR_CONFIRMED)
    result = assess_risk([host])[0]

    finding = next(f for f in result["risks"] if "SafeDESIGNER" in f["finding"])
    assert finding["severity"] == "Critical"


def test_br_unconfirmed_safedesigner_is_high_and_port_only():
    """A shared B&R port without probe confirmation must never report the
    same certainty as a confirmed device."""
    host = _host(
        [{"port": 50000, "state": "open", "protocol": "B&R SafeDESIGNER"}],
        vendor=BR_UNCONFIRMED,
    )
    result = assess_risk([host])[0]

    finding = next(f for f in result["risks"] if "SafeDESIGNER" in f["finding"])
    assert finding["severity"] == "High"
    assert finding["detection"] == "port_only"


def test_br_sdm_evidence_triggers_finding():
    host = _host(
        ports=[{"port": 80, "state": "open", "protocol": "HTTP"}],
        evidence=["System Diagnostics Manager (SDM) confirmed on port 80"],
        vendor=BR_CONFIRMED,
    )
    result = assess_risk([host])[0]

    assert any("SDM diagnostics interface exposed" in f["finding"] for f in result["risks"])


def test_multiple_services_contextual_risk():
    host = _host([
        {"port": 21, "state": "open", "protocol": "FTP"},
        {"port": 22, "state": "open", "protocol": "SSH"},
        {"port": 80, "state": "open", "protocol": "HTTP"},
    ])
    result = assess_risk([host])[0]

    assert any("Multiple services exposed" in f["finding"] for f in result["risks"])


def test_risk_severity_rollup_picks_highest():
    host = _host([
        {"port": 22, "state": "open", "protocol": "SSH"},       # Low
        {"port": 502, "state": "open", "protocol": "Modbus"},   # High
    ])
    result = assess_risk([host])[0]

    assert result["risk_severity"] == "High"


def test_no_findings_gives_none_severity():
    host = _host([])
    result = assess_risk([host])[0]

    assert result["risks"] == []
    assert result["risk_severity"] == "None"


def test_highest_severity_helper_respects_order():
    findings = [
        {"severity": "Low"},
        {"severity": "Critical"},
        {"severity": "Medium"},
    ]
    assert _highest_severity(findings) == "Critical"
    assert _highest_severity([]) is None


def test_severity_order_is_well_formed():
    assert SEVERITY_ORDER[0] == "Critical"
    assert SEVERITY_ORDER[-1] == "Info"
    assert len(set(SEVERITY_ORDER)) == len(SEVERITY_ORDER)


@pytest.mark.parametrize("protocol,expected_substring,expected_severity", [
    ("EtherNet/IP", "EtherNet/IP exposed", "High"),
    ("EtherNet/IP-IO", "implicit I/O exposed", "Medium"),
    ("DNP3", "DNP3 exposed", "High"),
    ("OPC UA", "OPC UA exposed", "Medium"),
    ("VNC", "VNC open", "High"),
    ("SNMP", "Possible SNMP service", "Medium"),
    ("S7", "Siemens S7 exposed", "High"),
])
def test_protocol_risk_flags(protocol, expected_substring, expected_severity):
    host = _host([{"port": 1, "state": "open", "protocol": protocol}])
    result = assess_risk([host])[0]

    match = next(
        (f for f in result["risks"] if expected_substring in f["finding"]), None
    )
    assert match is not None, f"expected a finding containing {expected_substring!r}"
    assert match["severity"] == expected_severity


def test_br_mapp_view_risk_requires_br_identification():
    """The 'B&R mapp View' service label alone is a port inference; the
    finding is only emitted once the fingerprinter has identified B&R."""
    host = _host(
        [{"port": 81, "state": "open", "protocol": "B&R mapp View"}],
        vendor=BR_CONFIRMED,
    )
    result = assess_risk([host])[0]

    match = next(
        (f for f in result["risks"] if "mapp View HMI exposed" in f["finding"]), None
    )
    assert match is not None
    assert match["severity"] == "Medium"


def test_br_engineering_port_risk():
    host = _host(
        [{"port": 11169, "state": "open", "protocol": "B&R ANSL"}],
        vendor=BR_UNCONFIRMED,
    )
    result = assess_risk([host])[0]

    finding = next(
        f for f in result["risks"]
        if "Automation Studio/PVI engineering port exposed" in f["finding"]
    )
    assert finding["severity"] == "High"
    assert finding["detection"] == "port_only"


def test_finding_schema_has_all_phase1_fields():
    host = _host([
        {"port": 502, "state": "open", "protocol": "Modbus"},
        {"port": 50000, "state": "open", "protocol": "B&R SafeDESIGNER"},
        {"port": 80, "state": "open", "protocol": "HTTP"},
    ])
    result = assess_risk([host])[0]

    for finding in result["risks"]:
        assert "impact" in finding
        assert "likelihood" in finding
        assert "recommendation" in finding and len(finding["recommendation"]) > 10
        assert "remediation_priority" in finding
        assert finding["remediation_priority"] in ("P1", "P2", "P3", "P4", "P5")
        assert "related_ports" in finding
        assert isinstance(finding["related_ports"], list)


def test_legacy_risk_score_and_asset_multiplier():
    from ot_recon.core.risk import legacy_score_explanation

    # Critical (40) + High (20) = 60
    findings = [{"severity": "Critical"}, {"severity": "High"}]

    generic_score = legacy_score_explanation(findings, "Unknown")["score"]
    assert generic_score == 60

    # Safety PLC: 60 * 1.3 = 78
    safety_score = legacy_score_explanation(findings, "Safety PLC")["score"]
    assert safety_score == 78

    # PLC: 60 * 1.2 = 72
    plc_score = legacy_score_explanation(findings, "PLC")["score"]
    assert plc_score == 72

    # Score should cap at 100
    huge_findings = [{"severity": "Critical"}] * 5  # 5 * 40 = 200
    capped_score = legacy_score_explanation(huge_findings, "PLC")["score"]
    assert capped_score == 100


def test_host_summary_content():
    host = _host([
        {"port": 502, "state": "open", "protocol": "Modbus"},
    ])
    host["type"] = "PLC"
    host["vendor"] = "Schneider"

    result = assess_risk([host])[0]
    summary = result.get("summary")

    assert summary is not None
    assert "Schneider PLC" in summary
    assert "High severity" in summary
    assert "Modbus" in summary
    assert "Recommended action:" in summary


def test_exposure_findings_default_to_observed_detection():
    """Open-port exposure is a directly observed fact, not an inference."""
    host = _host([{"port": 502, "state": "open", "protocol": "Modbus"}])
    result = assess_risk([host])[0]
    assert result["risks"] and all(f["detection"] == "observed" for f in result["risks"])


def test_detection_levels_are_all_defined_and_described():
    from ot_recon.core.risk import DETECTION_LEVELS
    assert set(DETECTION_LEVELS) == {"observed", "port_only", "product_matched",
                                     "version_matched", "inconclusive",
                                     "external_unverified"}
    assert all(len(v) > 20 for v in DETECTION_LEVELS.values())


def test_s7_remote_programmable_keyswitch_is_a_high_finding():
    host = _host([{"port": 102, "state": "open", "protocol": "S7"}])
    host["keyswitch_mode"] = "RUN-P"
    result = assess_risk([host])[0]

    finding = next(
        f for f in result["risks"]
        if "keyswitch allows remote programming" in f["finding"]
    )
    assert finding["severity"] == "High"
    assert finding["recommendation"]
    assert result["risk_score"] >= 20


def test_s7_remote_programmable_accepts_legacy_remote_run_wording():
    host = _host([{"port": 102, "state": "open", "protocol": "S7"}])
    host["keyswitch_mode"] = "REMOTE RUN"
    result = assess_risk([host])[0]
    assert any("keyswitch allows remote programming" in f["finding"] for f in result["risks"])


def test_s7_protection_level_1_is_a_high_finding():
    host = _host([{"port": 102, "state": "open", "protocol": "S7"}])
    host["protection_level"] = "Level 1 (No Protection / Open)"
    result = assess_risk([host])[0]

    finding = next(
        f for f in result["risks"]
        if "protection Level 1" in f["finding"]
    )
    assert finding["severity"] == "High"
    assert result["risk_score"] >= 20


def test_s7_protected_run_mode_adds_no_state_finding():
    host = _host([{"port": 102, "state": "open", "protocol": "S7"}])
    host["keyswitch_mode"] = "RUN"
    host["protection_level"] = "Level 2 (Write Protected)"
    result = assess_risk([host])[0]

    findings = [f["finding"] for f in result["risks"]]
    assert not any("keyswitch allows remote programming" in f for f in findings)
    assert not any("protection Level 1" in f for f in findings)


@pytest.mark.parametrize("severity, band", [
    ("Critical", 100), ("High", 75), ("Medium", 50), ("Low", 25), ("Info", 0),
])
def test_ordinal_band_is_invariant_to_repetition_and_inferred_role(severity, band):
    from ot_recon.core.risk import _calculate_risk_score
    row = {"severity": severity, "detection": "observed"}
    for role in ("Safety PLC", "HMI", None):
        assert _calculate_risk_score([row], role) == band
        assert _calculate_risk_score([row] * 50, role) == band


def test_triage_drivers_ties_and_review_are_independent():
    from ot_recon.core.risk import score_explanation
    high = {"detection": "observed", "severity": "High"}
    tentative = {"detection": "port_only", "severity": "Critical"}
    policy = dict(high, source="segmentation", severity="Critical")
    result = score_explanation([tentative, high, policy, high])
    assert result["drivers"] == [1, 3]
    assert result["score"] == 75 and result["review_peak"] == "Critical"
    assert result["contributions"][2]["state"] == "excluded"
    assert result["legacy"]["raw"] == 80
    assert score_explanation([policy, tentative])["score"] == 0
    assert score_explanation([])["review_peak"] is None


@pytest.mark.parametrize("updates, verdict, conflict, expected", [
    ({}, "confirmed", False, "eligible"),
    ({}, "not_applicable", False, "excluded"),
    ({}, "confirmed", True, "review"),
    ({}, "possible", False, "review"),
    ({"slot": 0}, "confirmed", False, "review"),
    ({"source": "nvd_live"}, "confirmed", False, "review"),
    ({"detection": "inconclusive", "severity": "Info"}, "likely", False, "review"),
])
def test_advisory_eligibility(updates, verdict, conflict, expected):
    from ot_recon.core.risk import score_explanation
    finding = {"severity": "Critical", "impact": "Critical", "cve": "A, B",
               "source": "local_db", "detection": "version_matched", **updates}
    host = {"identity_conflicts": {"model": ["A", "B"]} if conflict else {},
            "cve_applicability": [{"cve_ids": ["A", "B"], "status": verdict}]}
    result = score_explanation([finding], host=host)
    assert result["contributions"][0]["state"] == expected
    assert result["score"] == (100 if expected == "eligible" else 0)
    assert result["review_peak"] == ("Critical" if expected == "review" else None)


def test_modbus_wording_change_does_not_create_drift():
    from ot_recon.core import history
    old = {"finding": "Modbus exposed (no authentication)"}
    host = {"ip": "192.0.2.1", "ot_ports": [{"port": 502, "state": "open", "protocol": "Modbus"}]}
    finding, = assess_risk([host])[0]["risks"]
    assert "verify authentication" in finding["finding"]
    assert history._finding_key(old) == history._finding_key(finding)
