"""Versioned policy evidence, independent of enforcement and risk scoring."""
import hashlib
import json
import re

from ot_recon.core import instants


def exceptions(config, as_of, violations):
    rows = config.get("segmentation_exceptions", [])
    if not isinstance(rows, list):
        raise ValueError("segmentation_exceptions must be a list.")
    decisions = []
    for row in rows:
        if not isinstance(row, dict) or not all(isinstance(row.get(k), str) and row[k].strip()
                                               for k in ("finding_id", "ticket", "approved_by", "start", "end")):
            raise ValueError("Each exception needs finding_id, ticket, approved_by, start and end strings.")
        if not re.fullmatch("[0-9a-f]{64}", row["finding_id"]):
            raise ValueError("Use the complete lowercase segmentation finding ID.")
        first, last = instants.parse(row["start"]), instants.parse(row["end"])
        if last <= first:
            raise ValueError("Exception end must follow start.")
        time = instants.parse(as_of)
        status = "scheduled" if time < first else "expired" if time >= last else "active"
        decisions.append({key: row[key] for key in ("finding_id", "ticket", "approved_by", "start", "end")})
        decisions[-1].update(status=status, matched=row["finding_id"] in violations)
    return decisions


def record(config, scan, policy, evaluation):
    zones = {name: sorted(map(str, nets)) for name, nets in policy["zones"].items()}
    declared = [{"from": c["from"], "to": c["to"], "ports": sorted(c["ports"])}
                for c in policy["conduits"]]
    canonical = {"zones": zones, "conduits": sorted(declared, key=lambda c: (c["from"], c["to"], c["ports"]))}
    revision = hashlib.sha256(json.dumps(canonical, sort_keys=True).encode()).hexdigest()
    observed = set(evaluation["observed"])
    basis = "traffic" if scan["mode"] == "passive" else "reachability"
    violations = [f["finding_id"] for f in evaluation["findings"] if f["rule_id"] == "zone.conduit"]
    decisions = exceptions(config, scan["finished"], set(violations))
    return {"version": 1, "revision": revision, "zones": zones, "basis": basis,
            "crossings": evaluation["crossings"], "violations": sorted(violations),
            "conduits": [dict(c, status=basis if i in observed else "insufficient_evidence")
                         for i, c in enumerate(declared)], "exceptions": decisions}


def compare(before, after):
    old, new = before.get("assurance"), after.get("assurance")
    if not old and not new:
        return None
    if not old or not new:
        return {"status": "insufficient_history"}
    def declarations(item):
        return {(c["from"], c["to"], tuple(c["ports"])) for c in item["conduits"]}

    a, b = declarations(old), declarations(new)
    return {"status": "policy_changed" if old["revision"] != new["revision"] else "same_policy",
            "basis_changed": old["basis"] != new["basis"],
            "added": sorted(b - a), "removed": sorted(a - b),
            "changed_zones": sorted(name for name in old["zones"].keys() | new["zones"].keys()
                                    if old["zones"].get(name) != new["zones"].get(name)),
            "new_violations": sorted(set(new["violations"]) - set(old["violations"])),
            "no_longer_observed": sorted(set(old["violations"]) - set(new["violations"])),
            "expired": sum(row["status"] == "expired" for row in new["exceptions"])}


def summary(delta):
    if delta["status"] == "insufficient_history":
        return "Segmentation policy history incomplete."
    return (f"Segmentation {delta['status']} | evidence basis changed {delta['basis_changed']} | "
            f"conduits +{len(delta['added'])} / -{len(delta['removed'])} | "
            f"new violations {len(delta['new_violations'])} | "
            f"no longer observed {len(delta['no_longer_observed'])} | expired exceptions {delta['expired']}")
