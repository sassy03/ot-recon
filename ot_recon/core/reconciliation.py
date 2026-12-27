"""Conservative, order-independent matching against previously linked observations."""
from collections import Counter, defaultdict

from ot_recon.core.identity import normalized
from ot_recon.core.protocol_evidence import same_modbus_product


def identifiers(row):
    evidence = row.get("identity_evidence") or {}
    conflicts = row.get("identity_conflicts") or {}
    if not isinstance(evidence, dict) or not isinstance(conflicts, dict):
        raise ValueError("Invalid identity metadata.")
    values = {}
    for field in ("vendor", "serial_number", "mac", "model"):
        raw = row.get(field)
        if raw is not None and type(raw) not in (str, int):
            raise ValueError("Invalid identity value.")
        value = normalized(field, raw)
        sources = evidence.get(field, [])
        if not isinstance(sources, list) or any(not isinstance(s, dict) for s in sources):
            raise ValueError("Invalid identity evidence.")
        observed = {normalized(field, s.get("value")) for s in sources
                    if s.get("kind") == "observed"} - {""}
        if len(observed) > 1 or (observed and value and value not in observed):
            values["conflict"] = True
        if sources and value not in observed:
            value = ""
        values[field] = value
    if conflicts:
        values["conflict"] = True
    if not values["serial_number"].strip("0"):
        values["serial_number"] = ""
    if values["mac"].replace(":", "") in ("000000000000", "ffffffffffff"):
        values["mac"] = ""
    return values


def reconcile(previous, inventory):
    """Return (asset number or None, reason, candidates) for each incoming IP."""
    index = defaultdict(set)
    latest = {}
    for asset, ip, evidence in previous:
        fields = identifiers(evidence)
        latest[asset] = ip, fields, evidence
        index["ip", ip].add(asset)
        for key in ("serial_number", "mac"):
            if fields[key]:
                index[key, fields[key]].add(asset)

    incoming = {ip: identifiers(row) for ip, row in inventory.items()}
    counts = Counter((k, row[k]) for row in incoming.values()
                     for k in ("serial_number", "mac") if row[k])
    for ip, row in sorted(incoming.items()):
        serial, mac = row["serial_number"], row["mac"]
        candidates = sorted(index["ip", ip] | index["serial_number", serial] | index["mac", mac])
        match = None
        if row.get("conflict"):
            reason = "conflicting_evidence"
        elif counts["serial_number", serial] > 1 or counts["mac", mac] > 1:
            reason = "duplicate_identifier"
        elif not candidates:
            reason = "first_seen"
        elif len(candidates) > 1:
            reason = "multiple_candidates"
        else:
            asset = candidates[0]
            prior_ip, old, prior = latest[asset]
            changed = any(row[k] and old[k] and row[k] != old[k]
                          for k in ("vendor", "serial_number", "mac"))
            if row["model"] and old["model"] and row["model"] != old["model"]:
                changed = changed or not same_modbus_product(prior, inventory[ip])
            if old.get("conflict"):
                reason = "conflicting_history"
            elif changed:
                reason = "possible_replacement"
            elif prior_ip != ip:
                reason = "possible_reassignment"
            elif serial and serial == old["serial_number"] and row["vendor"] and row["vendor"] == old["vendor"]:
                match, reason = asset, "vendor_serial_ip"
            else:
                reason = "insufficient_identity"
        yield ip, match, reason, candidates
