# ot_recon/core/risk.py
#
# Host triage uses ordinal severity bands. Keep the original additive
# calculation available for historical comparisons only.

from ot_recon.core import cve as cve_engine
from ot_recon.core import applicability, vendors
from ot_recon.core.protocols.s7 import is_protection_level_1, is_remote_programmable

# How a finding was established - shown on every finding and in the report
# so a reader can tell "we saw this" from "this may apply, check it".
DETECTION_LEVELS = {
    "observed": "Directly observed on the device (open port / service / response).",
    "port_only": "Inferred from an open port number only; the service itself was not identified - verify.",
    "product_matched": "Product rule matched without a firmware check. Version applicability remains unverified.",
    "version_matched": "Firmware met a recorded range condition. Product identity and installation prerequisites still matter.",
    "inconclusive": "Product matches but the firmware version could not be read - verify manually.",
    "external_unverified": "NVD candidate only. Verify product identity and firmware applicability.",
}

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITY_ORDER)}

PRIORITY_MAP = {
    "Critical": "P1",
    "High": "P2",
    "Medium": "P3",
    "Low": "P4",
    "Info": "P5",
}

DEFAULT_IMPACT = {
    "Critical": "Critical",
    "High": "High",
    "Medium": "Medium",
    "Low": "Low",
    "Info": "Low",
}

DEFAULT_LIKELIHOOD = {
    "Critical": "High",
    "High": "Medium",
    "Medium": "Medium",
    "Low": "Low",
    "Info": "Low",
}

SCORE_MODEL = "host-triage-v1"
BANDS = {"Critical": 100, "High": 75, "Medium": 50, "Low": 25, "Info": 0}

# Legacy weights. These do not contribute to host-triage-v1.
SEVERITY_WEIGHTS = {
    "Critical": 40,
    "High": 20,
    "Medium": 10,
    "Low": 3,
    "Info": 0,
}

ASSET_MULTIPLIERS = {
    "Safety PLC": 1.3,
    "PLC": 1.2,
    "PLC/CPU": 1.2,
    "HMI": 1.1,
}


def _finding(
    text,
    severity,
    cve_id=None,
    advisory=None,
    impact=None,
    likelihood=None,
    recommendation=None,
    remediation_priority=None,
    related_ports=None,
    detection="observed",
    rule_id=None,
):
    return {
        "finding": text,
        "rule_id": rule_id,
        "severity": severity,
        "cve": cve_id,
        "advisory": advisory,
        "impact": impact or DEFAULT_IMPACT.get(severity, "Low"),
        "likelihood": likelihood or DEFAULT_LIKELIHOOD.get(severity, "Low"),
        "recommendation": recommendation or "Review configuration and limit network access.",
        "remediation_priority": remediation_priority or PRIORITY_MAP.get(severity, "P4"),
        "related_ports": related_ports or [],
        "detection": detection,
    }


def _highest_severity(findings):
    if not findings:
        return None

    return min(findings, key=lambda f: SEVERITY_RANK.get(f["severity"], 99))["severity"]


def legacy_score_explanation(findings, host_type=None):
    parts = [{"rule": item.get("rule_id") or item.get("cve") or item.get("finding"),
              "severity": item.get("severity"),
              "points": SEVERITY_WEIGHTS.get(item.get("severity"), 0)}
             for item in findings]
    raw = sum(item["points"] for item in parts)
    multiplier = ASSET_MULTIPLIERS.get(host_type, 1.0)
    return {"contributions": parts, "raw": raw, "asset_type": host_type,
            "multiplier": multiplier, "cap": 100, "score": min(100, round(raw * multiplier))}


def _basis(item, conflicts, verdicts):
    detection = item.get("detection")
    if item.get("source") == "segmentation":
        return "excluded", "Separate segmentation assessment"
    if item.get("severity") not in BANDS:
        return "review", "Unrecognized severity"
    if item.get("cve"):
        # A chassis module is a separate subject from its parent.
        if item.get("slot") is not None:
            return "review", "Verify module applicability separately"
        statuses = {status for code in item["cve"].split(",")
                    for status in verdicts.get(code.strip(), (None,))}
        if statuses == {"not_applicable"}:
            return "excluded", "Contradicted by applicability checks"
        if conflicts:
            return "review", "Conflicting asset identity"
        if item.get("source") != "local_db":
            return "review", "External product match requires verification"
        if statuses != {"confirmed"}:
            return "review", "Curated preconditions incomplete or inconsistent"
        if detection in ("product_matched", "version_matched"):
            return "eligible", "Curated preconditions met"
    elif detection == "observed":
        state_fields = {"risk.s7.keyswitch": "keyswitch_mode", "risk.s7.protection": "protection_level"}
        if state_fields.get(item.get("rule_id")) in (conflicts or {}):
            return "review", "Conflicting device state"
        if conflicts and (item.get("rule_id") or "").startswith("risk.br."):
            return "review", "Vendor-dependent rule with conflicting identity"
        return "eligible", "Observed exposure or device state"
    return "review", "Insufficient evidence for host score"


def score_explanation(findings, host_type=None, *, host=None):
    """Score the strongest supported finding and retain a separate review queue."""
    host = host or {}
    verdicts = {}
    for assessment in host.get("cve_applicability") or []:
        for code in assessment.get("cve_ids") or [assessment.get("cve")]:
            verdicts.setdefault(code, set()).add(assessment.get("status"))
    parts = []
    for index, item in enumerate(findings):
        state, reason = _basis(item, host.get("identity_conflicts"), verdicts)
        severity = item.get("severity")
        # Local rules downgrade uncertain matches to Info. Retain advisory
        # severity for review without treating it as an established exposure.
        if state == "review" and item.get("source") == "local_db" and severity == "Info":
            severity = item.get("impact") or severity
        parts.append({"index": index, "rule": item.get("rule_id") or item.get("cve") or item.get("finding"),
                      "severity": severity, "detection": item.get("detection"),
                      "state": state, "reason": reason, "band": BANDS.get(severity, 0)})
    score = max((p["band"] for p in parts if p["state"] == "eligible"), default=0)
    review = [p for p in parts if p["state"] == "review"]
    return {"model": SCORE_MODEL, "method": "maximum eligible band", "score": score,
            "drivers": [p["index"] for p in parts if p["state"] == "eligible" and score and p["band"] == score],
            "review_count": len(review), "review_peak": _highest_severity(review),
            "contributions": parts,
            "legacy": legacy_score_explanation(
                [f for f in findings if f.get("source") != "segmentation"], host_type)}


def _calculate_risk_score(findings, host_type=None):
    return score_explanation(findings, host_type)["score"]


def _generate_host_summary(host, findings, risk_score):
    """Generate a concise, human-readable risk summary for a host."""
    if not findings:
        return "No host findings recorded. Check coverage before drawing conclusions."

    sev_counts = {}
    for f in findings:
        s = f.get("severity", "Info")
        sev_counts[s] = sev_counts.get(s, 0) + 1

    counts_str = ", ".join(
        f"{c} {s}"
        for s, c in sorted(
            sev_counts.items(), key=lambda x: SEVERITY_RANK.get(x[0], 99)
        )
    )

    explanation = host["score_explanation"]
    if not explanation["drivers"]:
        return (f"No scored host exposure. {counts_str}. "
                f"Pending verification: {explanation['review_count']}. Check coverage.")
    top_finding = findings[explanation["drivers"][0]]
    top_text = top_finding.get("finding", "")
    highest_sev = top_finding.get("severity", "Info")

    vendor = host.get("vendor") or "Generic"
    dev_type = host.get("type") or "Device"

    return (
        f"{vendor} {dev_type} assessed with {highest_sev} severity (triage band {risk_score}/100) "
        f"across {len(findings)} finding(s) ({counts_str}). "
        f"Pending verification: {explanation['review_count']}. "
        f"Primary concern: {top_text}. Recommended action: {top_finding.get('recommendation')}"
    )


def _br_findings(host, ot_ports, open_ports, open_by_protocol):
    """B&R-specific findings. Port numbers alone never establish B&R: these
    need the vendor to be B&R - confirmed by a probe, or "unconfirmed" from
    the B&R-specific PVI/ANSL ports - and say which one applies."""

    findings = []
    br = vendors.br_status(host)
    evidence = host.get("evidence", [])

    if br is None:
        return findings

    confirmed = br == "confirmed"
    detection = "observed" if confirmed else "port_only"
    note = "" if confirmed else " - identified by port number only, verify"

    br_eng_ports = sorted(open_ports & vendors.BR_DISTINCTIVE_PORTS)
    if br_eng_ports:
        findings.append(_finding(
            "B&R Automation Studio/PVI engineering port exposed "
            "(proprietary protocol, weak/no built-in authentication)" + note,
            "High",
            impact="Critical",
            likelihood="High",
            recommendation="Filter ports 11159, 11160, and 11169 at network boundary; restrict access strictly to authorized Automation Studio engineering workstations.",
            remediation_priority="P2",
            related_ports=br_eng_ports,
            detection=detection,
            rule_id="risk.br.pvi",
        ))

    br_safe_ports = sorted(open_ports & vendors.BR_SAFETY_PORTS)
    if br_safe_ports:
        if confirmed:
            findings.append(_finding(
                "B&R SafeDESIGNER exposed (safety-PLC programming access \u2014 high impact if reachable)",
                "Critical",
                impact="Critical",
                likelihood="Medium",
                recommendation="IMMEDIATELY isolate safety network; block ports 50000/51000 from all general networks; enforce physical/key-switch lockout on safety controller.",
                remediation_priority="P1",
                related_ports=br_safe_ports,
                detection=detection,
                rule_id="risk.br.safety",
            ))
        else:
            findings.append(_finding(
                "Possible B&R SafeDESIGNER port open (safety-PLC programming access)" + note,
                "High",
                impact="Critical",
                likelihood="Low",
                recommendation="Confirm whether ports 50000/51000 belong to a B&R safety controller (SafeDESIGNER); if so, isolate the safety network and block these ports from all general networks.",
                remediation_priority="P2",
                related_ports=br_safe_ports,
                detection=detection,
                rule_id="risk.br.possible_safety",
            ))

    if any("System Diagnostics Manager" in e for e in evidence):
        findings.append(_finding(
            "B&R SDM diagnostics interface exposed (can leak system/firmware info)",
            "Medium",
            impact="Medium",
            likelihood="High",
            recommendation="Disable or password-protect System Diagnostics Manager (SDM) in Automation Studio configuration if not required for operations.",
            remediation_priority="P3",
            related_ports=sorted(open_ports & {80, 81, 8084}) or [80],
            rule_id="risk.br.sdm",
        ))

    mapp_view_seen = any("mapp View" in e for e in evidence)
    if "B&R mapp View" in open_by_protocol and (confirmed or mapp_view_seen):
        findings.append(_finding(
            "B&R mapp View HMI exposed over plain HTTP",
            "Medium",
            impact="Medium",
            likelihood="High",
            recommendation="Enable HTTPS (TLS) for mapp View web applications and redirect all HTTP requests to HTTPS.",
            remediation_priority="P3",
            related_ports=[p["port"] for p in ot_ports if p.get("protocol") == "B&R mapp View" and p.get("state") == "open"],
            rule_id="risk.br.hmi",
        ))

    return findings


def _s7_state_findings(host):
    """Operational findings for directly reported S7 keyswitch / protection
    values. Only values the device actually reported are scored; missing or
    unverified values are left to the coverage section."""

    findings = []
    s7_ports = [
        p["port"] for p in host.get("ot_ports", [])
        if p.get("protocol") == "S7" and p.get("state") == "open"
    ]
    if not s7_ports:
        return findings

    if is_remote_programmable(host.get("keyswitch_mode")):
        findings.append(_finding(
            "Siemens S7 keyswitch allows remote programming ("
            f"{host.get('keyswitch_mode')})",
            "High",
            impact="Critical",
            likelihood="High",
            recommendation="Set the CPU mode selector to RUN and restrict port 102 to authorised engineering stations so program downloads need a deliberate physical change.",
            remediation_priority="P2",
            related_ports=s7_ports,
            rule_id="risk.s7.keyswitch",
        ))

    if is_protection_level_1(host.get("protection_level")):
        findings.append(_finding(
            "Siemens S7 protection Level 1 (no password protection)",
            "High",
            impact="Critical",
            likelihood="High",
            recommendation="Configure PLC protection Level 2 or 3 with a strong password and verify that write access is limited to authorised engineering workstations.",
            remediation_priority="P2",
            related_ports=s7_ports,
            rule_id="risk.s7.protection",
        ))

    return findings


def assess_risk(data, cve_config=None, verbose=False):
    applicability.annotate(data)
    for host in data:
        findings = []

        ot_ports = host.get("ot_ports", [])

        open_by_protocol = {
            p["protocol"] for p in ot_ports if p["state"] == "open"
        }
        open_ports = {p["port"] for p in ot_ports if p["state"] == "open"}

        # \U0001f538 OT protocol risks
        if "Modbus" in open_by_protocol:
            findings.append(_finding(
                "Modbus exposed (verify authentication and access controls)",
                "High",
                impact="High",
                likelihood="High",
                recommendation="Restrict Modbus port 502 to authorized engineering/SCADA stations via firewall/VLAN; implement deep packet inspection (DPI) if supported.",
                remediation_priority="P2",
                related_ports=[p["port"] for p in ot_ports if p.get("protocol") == "Modbus" and p.get("state") == "open"],
                rule_id="risk.modbus",
            ))

        if "S7" in open_by_protocol:
            findings.append(_finding(
                "Siemens S7 exposed",
                "High",
                impact="Critical",
                likelihood="Medium",
                recommendation="Isolate port 102 from untrusted networks; enable S7-1500/1200 secure communication and disable legacy PUT/GET access.",
                remediation_priority="P2",
                related_ports=[p["port"] for p in ot_ports if p.get("protocol") == "S7" and p.get("state") == "open"],
                rule_id="risk.s7",
            ))

        if "EtherNet/IP" in open_by_protocol:
            findings.append(_finding(
                "EtherNet/IP exposed",
                "High",
                impact="High",
                likelihood="Medium",
                recommendation="Segment port 44818 behind industrial firewalls; enforce CIP Security (TLS/DTLS) if supported by the controller.",
                remediation_priority="P2",
                related_ports=[p["port"] for p in ot_ports if p.get("protocol") == "EtherNet/IP" and p.get("state") == "open"],
                rule_id="risk.enip",
            ))

        if "EtherNet/IP-IO" in open_by_protocol:
            findings.append(_finding(
                "EtherNet/IP implicit I/O exposed (UDP, cyclic control traffic)",
                "Medium",
                impact="High",
                likelihood="Low",
                recommendation="Restrict UDP port 2222 to the local I/O subnet/VLAN; do not route cyclic I/O across general plant networks.",
                remediation_priority="P3",
                related_ports=[p["port"] for p in ot_ports if p.get("protocol") == "EtherNet/IP-IO" and p.get("state") == "open"],
                rule_id="risk.enip.io",
            ))

        if "DNP3" in open_by_protocol:
            findings.append(_finding(
                "DNP3 exposed",
                "High",
                impact="High",
                likelihood="Medium",
                recommendation="Implement DNP3 Secure Authentication (SAv5) or encapsulate in IPsec/TLS tunnels.",
                remediation_priority="P2",
                related_ports=[p["port"] for p in ot_ports if p.get("protocol") == "DNP3" and p.get("state") == "open"],
                rule_id="risk.dnp3",
            ))

        if "OPC UA" in open_by_protocol:
            findings.append(_finding(
                "OPC UA exposed (check security config)",
                "Medium",
                impact="High",
                likelihood="Low",
                recommendation="Disable 'None' security policy (No Encryption / No Sign); enforce Basic256Sha256 or Aes128_Sha256_RsaOaep with user authentication.",
                remediation_priority="P3",
                related_ports=[p["port"] for p in ot_ports if p.get("protocol") == "OPC UA" and p.get("state") == "open"],
                rule_id="risk.opcua",
            ))

        # \U0001f538 B&R Automation risks (vendor-gated, see _br_findings)
        findings.extend(_br_findings(host, ot_ports, open_ports, open_by_protocol))

        # \U0001f538 IT/Access risks
        if "FTP" in open_by_protocol:
            findings.append(_finding(
                "FTP open (insecure protocol)",
                "Medium",
                impact="Medium",
                likelihood="High",
                recommendation="Disable FTP service and replace with SFTP or HTTPS; ensure anonymous access is disabled.",
                remediation_priority="P3",
                related_ports=[p["port"] for p in ot_ports if p.get("protocol") == "FTP" and p.get("state") == "open"],
                rule_id="risk.ftp",
            ))

        if "VNC" in open_by_protocol:
            findings.append(_finding(
                "VNC open (remote control risk)",
                "High",
                impact="High",
                likelihood="High",
                recommendation="Disable VNC or restrict via host firewall and VPN/SSH tunnel; enforce strong password authentication.",
                remediation_priority="P2",
                related_ports=[p["port"] for p in ot_ports if p.get("protocol") == "VNC" and p.get("state") == "open"],
                rule_id="risk.vnc",
            ))

        if "HTTP" in open_by_protocol:
            findings.append(_finding(
                "HTTP open (unencrypted web interface)",
                "Low",
                impact="Low",
                likelihood="Medium",
                recommendation="Migrate management interfaces to HTTPS (TLS) and disable plaintext HTTP.",
                remediation_priority="P4",
                related_ports=[p["port"] for p in ot_ports if p.get("protocol") == "HTTP" and p.get("state") == "open"],
                rule_id="risk.http",
            ))

        if "SSH" in open_by_protocol:
            findings.append(_finding(
                "SSH open (remote admin access)",
                "Low",
                impact="Medium",
                likelihood="Low",
                recommendation="Enforce key-based authentication, disable root login, and restrict access via management ACL.",
                remediation_priority="P4",
                related_ports=[p["port"] for p in ot_ports if p.get("protocol") == "SSH" and p.get("state") == "open"],
                rule_id="risk.ssh",
            ))

        snmp_ports = [p["port"] for p in ot_ports if p.get("protocol") == "SNMP"
                      and p.get("state") == "open" and p["port"] != 162]
        if snmp_ports:
            findings.append(_finding(
                "Possible SNMP service (access controls unverified)",
                "Medium",
                impact="Medium",
                likelihood="Unknown",
                recommendation="Verify the management service, permitted monitoring clients and read-only access policy.",
                remediation_priority="P3",
                related_ports=snmp_ports,
                detection="port_only",
                rule_id="risk.snmp",
            ))

        # \U0001f538 Contextual risk
        if len(open_ports) > 2:
            findings.append(_finding(
                "Multiple services exposed (larger attack surface)",
                "Low",
                impact="Low",
                likelihood="Medium",
                recommendation="Disable unnecessary network services according to the principle of least functionality.",
                remediation_priority="P4",
                related_ports=sorted(open_ports),
                rule_id="risk.multiple_services",
            ))

        # \U0001f538 Reported S7 operational state (keyswitch / protection)
        findings.extend(_s7_state_findings(host))

        # \U0001f538 Known-CVE correlation (model/firmware/evidence-aware)
        findings.extend(cve_engine.correlate(host, cve_config=cve_config, verbose=verbose))

        host["risks"] = findings
        host["risk_severity"] = _highest_severity(findings) or "None"
        host["score_explanation"] = score_explanation(findings, host.get("type"), host=host)
        host["risk_score"] = host["score_explanation"]["score"]
        host["summary"] = _generate_host_summary(host, findings, host["risk_score"])

    return data
