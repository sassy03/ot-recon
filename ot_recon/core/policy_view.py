"""Bind historical traffic observations to their own frozen policy evidence."""
from collections import defaultdict
from ipaddress import ip_network

from . import assurance, evidence, zones


def _restore(saved):
    # Validate before normalization. A malformed list must never become a wildcard.
    if (type(saved["version"]) is not int or saved["version"] != 1 or saved["basis"] != "traffic"
            or not isinstance(saved["zones"], dict) or not saved["zones"]
            or not isinstance(saved["conduits"], list) or not isinstance(saved["exceptions"], list)
            or type(saved["crossings"]) is not int):
        raise ValueError
    owners = {}
    for name, cidrs in saved["zones"].items():
        if not isinstance(name, str) or not name.strip() or not isinstance(cidrs, list) or not cidrs:
            raise ValueError
        for cidr in cidrs:
            if not isinstance(cidr, str) or str(ip_network(cidr)) != cidr:
                raise ValueError
            # A tie would depend on dictionary order, which archives can change.
            if owners.setdefault(cidr, name) != name:
                raise ValueError
    for rule in saved["conduits"]:
        if (rule["from"] not in saved["zones"] or rule["to"] not in saved["zones"]
                or not isinstance(rule["ports"], list)
                or any(type(p) is not int or not 1 <= p <= 65535 for p in rule["ports"])):
            raise ValueError
    return zones.load_policy(saved)


def _bind(scan, saved, rows):
    policy = _restore(saved)
    # The evaluator counts a service once across interfaces. Preserve its original
    # coordinate system for IDs, while keeping interface rows separate for display.
    services = {}
    for row in rows:
        key = (row["src"], row["dst"], row["port"], row["transport"])
        services.setdefault(key, row)
    result = zones.evaluate([], policy, list(services.values()))
    violations = {}
    for finding in result["findings"]:
        evidence.identify({"ip": finding["ip"], "risks": [finding]})
        violations[tuple(finding["subject"])] = finding
    # Use the original assessment time for exception status, never today's clock.
    config = {"segmentation_exceptions": saved["exceptions"]}
    review = assurance.record(config, scan, policy, result)
    if any(review[key] != saved[key] for key in ("revision", "violations", "crossings")):
        raise ValueError
    if any(a["status"] != b["status"] for a, b in zip(saved["conduits"], review["conduits"], strict=True)):
        raise ValueError
    exceptions = defaultdict(list)
    for recorded, checked in zip(saved["exceptions"], review["exceptions"], strict=True):
        if recorded["status"] != checked["status"] or recorded["matched"] is not checked["matched"]:
            raise ValueError
        if checked["matched"]:
            exceptions[checked["finding_id"]].append(checked["status"])

    membership = {ip: zones.zone_of(ip, policy) for ip in sorted({addr for k in services for addr in k[:2]})}
    decisions = {}
    for key in services:
        source, target = membership[key[0]], membership[key[1]]
        if source is None or target is None:
            decision = {"status": "unassigned"}
        elif source == target:
            decision = {"status": "internal"}
        elif key in violations:
            finding = violations[key]
            decision = {"status": "violation", "severity": finding["severity"],
                        "finding_id": finding["finding_id"]}
        else:
            decision = {"status": "permitted"}
        decisions[key] = decision
    return dict(status="recorded", revision=review["revision"], zones=review["zones"],
                conduits=review["conduits"], membership=membership, violations=len(violations),
                exceptions=dict(exceptions), crossings=review["crossings"],
                rows=[decisions[(r["src"], r["dst"], r["port"], r["transport"])] for r in rows])


def project(scan, recorded):
    """Project only verified fields. Missing policy never implies permission."""
    saved = scan.get("assurance")
    if recorded is None or saved is None or scan.get("mode") != "passive":
        return None
    try:
        return _bind(scan, saved, recorded["flows"])
    except (KeyError, ValueError, TypeError, AttributeError, OverflowError):
        return {"status": "unverified"}


def compare(before, after, withheld):
    """Report policy drift separately from changes in packet counts."""
    if not before and not after:
        return None
    if not all(p and p["status"] == "recorded" for p in (before, after)):
        return {"status": "unavailable"}
    if withheld:
        return {"status": "withheld"}

    def rules(policy):
        return {(r["from"], r["to"], tuple(r["ports"])) for r in policy["conduits"]}

    def indexes(policy):
        return {r["finding_id"]: i for i, r in enumerate(policy["rows"]) if r["status"] == "violation"}

    a, b = indexes(before), indexes(after)
    old, new = rules(before), rules(after)
    return dict(status="same_policy" if before["revision"] == after["revision"] else "policy_changed",
                changed_zones=sorted(k for k in before["zones"].keys() | after["zones"].keys()
                                     if before["zones"].get(k) != after["zones"].get(k)),
                added=[_rule(r) for r in sorted(new - old)],
                removed=[_rule(r) for r in sorted(old - new)],
                newly_recorded=sorted(b[k] for k in b.keys() - a.keys()),
                not_recorded=sorted(a[k] for k in a.keys() - b.keys()),
                continuing=len(a.keys() & b.keys()),
                severity_changes=sorted(b[k] for k in a.keys() & b.keys()
                                        if before["rows"][a[k]]["severity"] != after["rows"][b[k]]["severity"]),
                exception_changes=sorted(b[k] for k in a.keys() & b.keys()
                                         if sorted(before["exceptions"].get(k, [])) !=
                                         sorted(after["exceptions"].get(k, []))))


def _rule(rule):
    return {"from": rule[0], "to": rule[1], "ports": list(rule[2])}
