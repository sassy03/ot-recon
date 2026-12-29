# ot_recon/core/applicability.py
#
# Static (no new traffic) CVE applicability assessment.
#
# The local CVE correlator answers "does this advisory mention this
# product?". That is useful, but it is not the same question a PoC
# developer asks: "is this CVE actually reachable/applicable on THIS
# device, and what evidence is still missing?".
#
# This module turns each curated rule into an explicit, auditable
# precondition checklist:
#
#   vendor    the device is from the vendor the rule belongs to
#   model     the model/evidence matches the affected product
#   port      the service the advisory needs is actually open
#   evidence  the positive identification string was observed
#   firmware  the installed firmware is inside the affected range
#
# Each precondition is met / unmet / unknown, and the aggregate verdict is:
#
#   confirmed       every recorded rule precondition is met
#   likely          product preconditions met, firmware could not be read
#   possible        some preconditions met, none contradicted
#   not_applicable  a hard precondition is contradicted (wrong model,
#                   port closed, firmware patched, evidence absent)
#   unknown         not enough data to say anything
#
# It deliberately never turns an absence of evidence into a confirmation.

import ipaddress

from ot_recon.core import cve as cve_module, cve_evidence


STATUSES = ("confirmed", "likely", "possible", "not_applicable", "unknown")

_CONFIDENCE = {
    "confirmed": "high",
    "likely": "medium",
    "possible": "low",
    "unknown": "low",
    "not_applicable": "none",
}


def _pc(name, required, observed, result, detail):
    return {
        "name": name,
        "required": required,
        "observed": observed,
        "result": result,
        "detail": detail,
    }


def _open_ports(host):
    return {
        p.get("port")
        for p in host.get("ot_ports", []) or []
        if p.get("state", "open") == "open"
    }


def _assess_vendor(host, entry_vendor_key):
    host_key = cve_module._vendor_key(host.get("vendor"))

    if host_key is None:
        return _pc("vendor", entry_vendor_key, host.get("vendor"), "unknown",
                   "vendor not identified")

    if host_key != entry_vendor_key:
        return _pc("vendor", entry_vendor_key, host.get("vendor"), "unmet",
                   f"device vendor maps to {host_key!r}, not {entry_vendor_key!r}")

    return _pc("vendor", entry_vendor_key, host.get("vendor"), "met",
               "vendor matches")


def _has_model_identity(host):
    """True when we actually have model/identity data, not just any evidence.

    An HTTP title or a generic banner is evidence, but it is not a product
    identification - treating it as one would turn "we don't know the model"
    into a false "this model is not affected"."""

    model = (host.get("model") or "").strip()
    if model and model.lower() not in ("-", "unknown", "n/a", "none"):
        return True

    markers = (
        "siemens mlfb:", "component name:", "s7 module type:",
        "system name:", "device type:", "modbus product:",
        "modbus vendor:", "vendor:", "model:", "product name:",
        "br-info title:", "component:",
    )

    for evidence in host.get("evidence") or []:
        text = str(evidence).lower()
        if any(marker in text for marker in markers):
            return True

    return False


def _assess_model(host, model_contains):
    space = cve_module._model_search_space(host)
    hit = any(str(m).lower() in space for m in model_contains)

    if hit:
        return _pc("model", model_contains, host.get("model"), "met",
                   "model/evidence matches an affected product string")

    # No model and no model-identifying evidence means we cannot rule it in
    # OR out. Generic evidence (e.g. an HTTP title) is not identity data.
    if not _has_model_identity(host):
        return _pc("model", model_contains, None, "unknown",
                   "model/evidence was not collected")

    return _pc("model", model_contains, host.get("model"), "unmet",
               "model does not match the affected product")


def _assess_port(host, required_port):
    ports = _open_ports(host)

    if required_port in ports:
        return _pc("port", required_port, sorted(p for p in ports if p is not None),
                   "met", "required service port is open")

    return _pc("port", required_port, sorted(p for p in ports if p is not None),
               "unmet", "required service port is not open")


def _assess_evidence(host, required_evidence):
    evidence = [str(e) for e in (host.get("evidence") or [])]

    if any(required_evidence in e for e in evidence):
        return _pc("evidence", required_evidence, evidence, "met",
                   "required identification string was observed")

    return _pc("evidence", required_evidence, evidence, "unmet",
               "required identification string was not observed")


def _assess_firmware(host, firmware_lt):
    firmware = host.get("firmware")
    cmp_result = cve_module._version_lt(firmware, firmware_lt)

    if cmp_result is True:
        return _pc("firmware", f"< {firmware_lt}", firmware, "met",
                   "installed firmware is in the affected range")

    if cmp_result is False:
        return _pc("firmware", f"< {firmware_lt}", firmware, "unmet",
                   "installed firmware is at or above the fixed version")

    return _pc("firmware", f"< {firmware_lt}", firmware, "unknown",
               "firmware was not read or could not be parsed")


def assess_entry(host, entry, entry_vendor_key, *, subject=None):
    """Assess one curated CVE rule against one host. Pure/offline."""

    match = entry.get("match", {}) or {}
    preconditions = [_assess_vendor(host, entry_vendor_key)]

    if match.get("model_contains"):
        preconditions.append(_assess_model(host, match["model_contains"]))

    if match.get("requires_port"):
        preconditions.append(_assess_port(host, match["requires_port"]))

    if match.get("requires_evidence"):
        preconditions.append(_assess_evidence(host, match["requires_evidence"]))

    if match.get("firmware_lt"):
        preconditions.append(_assess_firmware(host, match["firmware_lt"]))

    results = [p["result"] for p in preconditions]

    if not results:
        status = "unknown"
        note = "rule has no matching conditions, so it cannot be assessed"
    elif "unmet" in results:
        status = "not_applicable"
        note = "a required precondition is contradicted"
    elif all(r == "met" for r in results):
        status = "confirmed"
        note = "all preconditions are met"
    else:
        # Identity/preconditions met, but at least one value is unknown.
        identity = {"vendor", "model", "port", "evidence"}
        identity_results = [p["result"] for p in preconditions if p["name"] in identity]
        if identity_results and all(r == "met" for r in identity_results):
            status = "likely"
            note = "product preconditions met; firmware still needs verification"
        elif "met" in results:
            status = "possible"
            note = "some preconditions met, others could not be verified"
        else:
            status = "unknown"
            note = "not enough information to assess applicability"

    cve_ids = [entry["id"]] + list(entry.get("also", []) or [])

    assessment = {
        "cve": entry["id"],
        "also": list(entry.get("also", []) or []),
        "cve_ids": cve_ids,
        "title": entry.get("title", ""),
        "severity": entry.get("severity", "Medium"),
        "advisory": entry.get("advisory"),
        "status": status,
        "confidence": _CONFIDENCE[status],
        "applicable": status in ("confirmed", "likely"),
        "worth_testing": status in ("confirmed", "likely", "possible"),
        "preconditions": preconditions,
        "missing": [p for p in preconditions if p["result"] != "met"],
        "note": note,
    }
    subject = subject if subject is not None else cve_evidence.context(host)
    assessment["applicability_evidence"] = cve_evidence.rule(assessment, *subject)
    return assessment


def _load_db(db=None):
    return db if db is not None else cve_module._load_db()


def assess_host(host, db=None):
    """Assess every curated rule for the host's vendor. Returns a list."""

    db = _load_db(db)
    vendor_key = cve_module._vendor_key(host.get("vendor"))

    if vendor_key is None or vendor_key not in db:
        return []

    subject = cve_evidence.context(host)
    return [assess_entry(host, entry, vendor_key, subject=subject) for entry in db[vendor_key]]


def assess_cve(host, cve_id, db=None):
    """Assess one CVE (or one of its aliases) against a host, searching every
    vendor section so a mismatched vendor is reported as not_applicable
    rather than silently skipped."""

    db = _load_db(db)
    target = (cve_id or "").strip().upper()
    out = []

    for vendor_key, entries in db.items():
        for entry in entries:
            ids = [entry.get("id", "")] + list(entry.get("also", []) or [])
            if any(str(i).upper() == target for i in ids):
                out.append(assess_entry(host, entry, vendor_key))

    return out


def annotate(data, db=None):
    """Attach host["cve_applicability"] to every host. Returns `data` so it
    can be used inline in the scan pipeline."""

    db = _load_db(db)

    for host in data:
        host["cve_applicability"] = assess_host(host, db=db)

    return data


def rule_basis(assessment, conflicts=None):
    """Explain the limits of a saved rule verdict without re-evaluating a device."""
    checks = assessment.get("preconditions") or []
    if not checks:
        return "Rule evidence unrecorded"
    if conflicts:
        return "Review conflicting identity evidence"
    if not isinstance(checks, list) or any(not isinstance(pc, dict) or not isinstance(pc.get("name"), str)
                                           for pc in checks):
        return "Review malformed rule evidence"
    results = {pc.get("name"): pc.get("result") for pc in checks}
    if len(results) != len(checks):
        return "Review repeated preconditions"
    if assessment.get("status") == "confirmed":
        if any(result != "met" for result in results.values()):
            return "Review inconsistent rule evidence"
        if "model" not in results:
            return "No model check recorded"
        if "firmware" in results:
            return "Product and firmware rule matched"
        return "Product rule matched without a firmware check"
    if assessment.get("status") == "not_applicable":
        if any(results.get(k) == "unmet" for k in ("vendor", "model", "firmware")):
            return "Outside this recorded rule"
        return "Missing service or evidence alone cannot establish exclusion"
    if results.get("firmware") == "unknown":
        return "Firmware eligibility unresolved"
    return "Rule evidence incomplete"


def summarize(assessment):
    """One-line human summary for the CLI."""

    missing = [p["name"] for p in assessment.get("missing", [])]
    line = (
        f"{assessment['cve']}: {assessment['status']} "
        f"(confidence: {assessment['confidence']})"
    )

    if missing:
        line += f" - missing: {', '.join(missing)}"

    detail = assessment.get("applicability_evidence") or cve_evidence.rule(assessment)
    return line + " - " + rule_basis(assessment, detail["conflicts"]) + " - " + " / ".join(cve_evidence.lines(detail))


def target_is_single_private_host(target):
    """True if `target` is exactly one IPv4 address in approved (private /
    loopback / documentation) space. Used by the PoC runner gate."""

    try:
        net = ipaddress.ip_network(str(target).strip(), strict=False)
    except ValueError:
        return False

    if net.version != 4 or net.num_addresses != 1:
        return False

    from ot_recon.core import guardrails
    return any(net.subnet_of(approved) for approved in guardrails.APPROVED_NETWORKS)
