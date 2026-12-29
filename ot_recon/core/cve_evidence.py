"""Explain the scope of existing CVE verdicts without running any matching rules."""
from . import components, identity, quality


LEVELS = ("supported", "limited", "conflicting", "unrecorded")
IDENTITY = ("vendor", "model", "firmware")
CHECKS = (*IDENTITY, "port", "evidence")


def _rows(value):
    return value if isinstance(value, list) else []


def context(host, slot=None):
    """Do not borrow parent identity or unrelated component evidence for a slot."""
    result = set()
    inferred = set()
    if slot is None:
        fields = host.get("identity_conflicts") or {}
        if isinstance(fields, dict):
            result.update(k for k in fields if k in identity.FIELDS)
        elif fields:
            result.add("identity")
        for field in IDENTITY:
            state = quality.attribute(host, field, result)["state"]
            if state == "conflict":
                result.add(field)
            elif state == "inferred":
                inferred.add(field)
    subject = ("hardware", "endpoint") if slot is None else ("module", f"slot.{slot}")
    for item in (components.inventory(host) or {}).get("items", []):
        if (item["kind"], item["id"]) == subject:
            result.update(item["conflicts"])
    return sorted(result), sorted(inferred)


def _result(level, reason, *, met=(), missing=(), unmet=(), disputed=(), rules=0):
    return dict(version=1, confidence=level, explanation=reason, met=sorted(met),
                missing=sorted(missing), unmet=sorted(unmet), conflicts=sorted(disputed), rules=rules)


def rule(row, disputed=(), inferred=()):
    """Separate rule completeness from a vendor's actual product applicability."""
    checks = _rows(row.get("preconditions"))
    outcomes = {}
    conflicts_found = set(disputed)
    for check in checks:
        if not isinstance(check, dict) or check.get("name") not in CHECKS:
            conflicts_found.add("invalid check")
            continue
        field = check["name"]
        result = check.get("result")
        if field in outcomes or result not in ("met", "unmet", "unknown"):
            conflicts_found.add(field)
        outcomes[field] = result
    met = {k for k, v in outcomes.items() if v == "met"}
    unmet = {k for k, v in outcomes.items() if v == "unmet"}
    missing = {k for k, v in outcomes.items() if v == "unknown"} | (set(IDENTITY) - outcomes.keys())
    for check in checks:
        if isinstance(check, dict) and check.get("name") in IDENTITY and check.get("result") == "met":
            field = check["name"]
            if not identity.normalized(field, check.get("observed")):
                missing.add(field)
                met.discard(field)
    for field in inferred:
        if field in met:
            missing.add("direct " + field + " observation")
    status = row.get("status")
    if checks and ((status == "confirmed" and (unmet or "unknown" in outcomes.values()))
                   or (status == "not_applicable" and not unmet)
                   or (status in ("likely", "possible", "unknown") and unmet)):
        conflicts_found.add("verdict and checks")
    if conflicts_found:
        level, reason = "conflicting", "Resolve conflicting observations or inconsistent rule evidence."
    elif not checks:
        level, reason = "unrecorded", "No saved rule checks are available."
    elif unmet.intersection(IDENTITY):
        level, reason = "limited", "A product or version check contradicts this rule. Review other rules separately."
    elif unmet:
        level, reason = "limited", "Missing service or identification evidence alone cannot establish exclusion."
    elif inferred:
        level, reason = "limited", "Identity depends on inference. Direct evidence is missing."
    elif status != "confirmed" or missing:
        level, reason = "limited", "The recorded rule does not establish a complete product and firmware match."
    else:
        level, reason = "supported", "Recorded product, firmware and other required checks agree."
    return _result(level, reason, met=met, missing=missing, unmet=unmet, disputed=conflicts_found, rules=1)


def _ids(row):
    values = _rows(row.get("cve_ids")) or [row.get("cve"), *_rows(row.get("also"))]
    return {c.strip().upper() for c in values if isinstance(c, str) and c.strip()}


def explain(host, finding, *, subject=None):
    """Explain one occurrence, keeping external, slot and host subjects distinct."""
    slot = finding.get("slot")
    disputed, inferred = subject if subject is not None else context(host, slot)
    if slot is not None:
        return _result("conflicting" if disputed else "limited",
                       "Module evidence needs separate review. Parent checks do not apply to this slot.",
                       missing=["module rule checks"], disputed=disputed)
    if finding.get("source") == "nvd_live":
        basis = {"description_only": "Description text only", "cpe_tokens": "CPE token overlap",
                 "no_model_tokens": "No usable model tokens"}.get(str(finding.get("candidate_basis")),
                                                                  "Candidate basis unrecorded")
        return _result("conflicting" if disputed else "limited",
                       basis + ". External candidates require independent product and configuration review.",
                       missing=["exact product", "configuration"], disputed=disputed)
    codes = {c.strip().upper() for c in str(finding.get("cve") or "").split(",") if c.strip()}
    rows = _rows(host.get("cve_applicability") or host.get("applicability"))
    matches = [r for r in rows if isinstance(r, dict) and codes & _ids(r)]
    if not matches or finding.get("source") != "local_db":
        return _result("conflicting" if disputed else "unrecorded",
                       "No attributable local rule evidence was recorded for this occurrence.",
                       missing=["rule checks"], disputed=disputed)
    if len(matches) > 1:
        states = {str(r.get("status")) for r in matches}
        mixed = len(states) > 1
        issues = set(disputed)
        if mixed:
            issues.add("rule verdicts")
        missing = set()
        for match in matches:
            detail = rule(match, disputed, inferred)
            issues.update(detail["conflicts"])
            missing.update(detail["missing"])
        return _result("conflicting" if issues else "limited",
                       "Multiple rules share these identifiers. Review each recorded verdict separately.",
                       missing=missing, disputed=issues, rules=len(matches))
    result = rule(matches[0], disputed, inferred)
    if codes - _ids(matches[0]):
        result["missing"].append("alias coverage")
        if result["confidence"] == "supported":
            result.update(confidence="limited", explanation="Only some reported identifiers have rule evidence.")
    return result


def annotate(host, findings):
    by_subject = {}
    for item in findings:
        if item.get("cve"):
            slot = item.get("slot")
            if slot not in by_subject:
                by_subject[slot] = context(host, slot)
            item["applicability_evidence"] = explain(host, item, subject=by_subject[slot])


def view(host, item):
    """Keep legacy projections read-only and avoid using today's advisory database."""
    if not item.get("cve"):
        return None
    saved = item.get("applicability_evidence")
    if (isinstance(saved, dict) and saved.get("version") == 1 and saved.get("confidence") in LEVELS
            and isinstance(saved.get("explanation"), str)
            and all(isinstance(saved.get(k), list) and all(isinstance(x, str) for x in saved[k])
                    for k in ("met", "missing", "unmet", "conflicts"))):
        return saved
    return explain(host, item)


def lines(detail):
    if not detail:
        return []
    result = [f"Applicability evidence ({detail['confidence']}) — {detail['explanation']}"]
    if type(detail.get("rules")) is int and detail["rules"] > 1:
        result.append(f"Recorded rules: {detail['rules']}")
    for key, label in (("met", "Met rule checks"), ("missing", "Missing or unchecked"),
                       ("unmet", "Unmet checks"), ("conflicts", "Conflicting evidence")):
        if detail.get(key):
            result.append(label + ": " + ", ".join(detail[key]))
    return result
