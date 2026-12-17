# ot_recon/core/classifier.py
#
# Classifies assets using evidence-first rules into a strict, standardized
# device-type controlled vocabulary (PLC, Safety PLC, HMI, Field Device,
# Industrial Server, Unknown). Provides quantitative confidence scores (0-100)
# and explicit detection_method / evidence_based metadata.
#
# evidence_based is True only when a probe response supports the type.
# Anything derived from port numbers is "port_signature" / evidence_based
# False, so the coverage section reports it as unconfirmed.

import re

from ot_recon.core import vendors

CONTROLLED_TYPES = [
    "PLC",
    "Safety PLC",
    "HMI",
    "Field Device",
    "Industrial Server",
    "Unknown",
]

CONFIDENCE_SCORES = {
    "Very High": 95,
    "High": 80,
    "Medium": 50,
    "Low": 20,
}

_FIELD_DEVICE_EVIDENCE_RE = re.compile(
    r"Communication[s]?\s+Adapter|Ethernet\s+Adapter|Network\s+Adapter|AC\s+Drive|Motor\s+Drive|Discrete\s+I/O",
    re.IGNORECASE,
)
_ROCKWELL_ADAPTER_MODEL_RE = re.compile(
    r"\b17\d\d-(?:AENT|AENTR|EN2T|EN2TR|EN3T|EN3TR|ENBT|ENET|EWEB|ENTR)\b", re.IGNORECASE
)
_ADAPTER_MODEL_RE = re.compile(
    r"\b(?:adapter|ethernet\s*adapter|comm\w*\s*adapter)\b", re.IGNORECASE
)


def _open_protocols(host):
    """Open protocols from ot_ports, falling back to services."""
    protocols = [
        p["protocol"]
        for p in host.get("ot_ports", [])
        if p.get("protocol") and p.get("state", "open") == "open"
    ]
    if not protocols and "services" in host:
        protocols = [
            s["protocol"]
            for s in host["services"]
            if s.get("protocol") and s.get("state", "open") == "open"
        ]
    return protocols


def _open_ports(host):
    ports = {p["port"] for p in host.get("ot_ports", []) if p.get("state", "open") == "open" and "port" in p}
    if not ports:
        ports = {s["port"] for s in host.get("services", []) if s.get("state", "open") == "open" and "port" in s}
    return ports


def _set(host, dev_type, confidence, method, evidence_based):
    host["type"] = dev_type
    host["confidence"] = confidence
    host["detection_method"] = method
    host["evidence_based"] = evidence_based


def classify(data):

    for host in data:

        evidence = host.get("evidence", [])
        protocols = _open_protocols(host)
        open_ports = _open_ports(host)
        model = str(host.get("model") or "")
        br = vendors.br_status(host)

        #
        # Evidence-based classification (Active Probes / Deep Fingerprints)
        #

        if (
            any("SIMATIC HMI" in e for e in evidence)
            or any("Human-Machine Interface" in e for e in evidence)
            or any("PanelView" in e for e in evidence)
            or "panelview" in model.lower()
        ):
            _set(host, "HMI", "Very High", "active_probe", True)

        elif any("GuardLogix" in e for e in evidence) or "guardlogix" in model.lower():
            _set(host, "Safety PLC", "High", "active_probe", True)

        elif any("S7comm response confirmed (PLC/CPU)" in e for e in evidence) or any(
            "Programmable Logic Controller" in e for e in evidence
        ):
            _set(host, "PLC", "Very High", "active_probe", True)

        elif any(_FIELD_DEVICE_EVIDENCE_RE.search(e) for e in evidence):
            _set(host, "Field Device", "Very High", "active_probe", True)

        elif model and (_ROCKWELL_ADAPTER_MODEL_RE.search(model) or _ADAPTER_MODEL_RE.search(model)):
            _set(host, "Field Device", "High", "active_probe", True)

        #
        # B&R Automation
        #

        elif br == "confirmed" and open_ports & vendors.BR_SAFETY_PORTS:
            # B&R confirmed by a probe; an open SafeDESIGNER port suggests a
            # safety controller, but that part rests on the port number only.
            _set(host, "Safety PLC", "Medium", "port_signature", False)

        elif any("mapp View" in e for e in evidence):
            _set(host, "HMI", "High", "active_probe", True)

        elif any("System Diagnostics Manager" in e for e in evidence):
            # SDM runs directly on the B&R PLC/CPU runtime
            _set(host, "PLC", "High", "active_probe", True)

        elif br == "unconfirmed":
            # B&R-specific engineering port(s) open, no probe confirmation
            _set(host, "PLC", "Medium", "port_signature", False)

        #
        # Protocol-based Fallback Heuristics (Lower Confidence)
        #

        elif "Modbus" in protocols:
            _set(host, "Field Device", "Medium", "heuristic", False)

        elif "S7" in protocols:
            _set(host, "PLC", "Medium", "heuristic", False)

        elif "EtherNet/IP" in protocols:
            _set(host, "PLC", "Medium", "heuristic", False)

        elif "OPC UA" in protocols:
            _set(host, "Industrial Server", "Medium", "heuristic", False)

        else:
            _set(host, "Unknown", "Low", "none", False)

        # Quantify confidence score (0-100)
        host["confidence_score"] = CONFIDENCE_SCORES.get(host["confidence"], 20)

    return data
