"""Derive current timelines from linked observations in import order."""
from ot_recon.core import components
from ot_recon.core.identity import normalized
from ot_recon.core.protocol_evidence import same_modbus_product


def transitions(rows):
    previous = None
    for row in rows:
        evidence = row["evidence"]
        events = []
        if previous is None:
            events.append({"kind": "first_seen"})
        else:
            if previous["ip"] != row["ip"]:
                events.append({"kind": "address_changed", "before": previous["ip"], "after": row["ip"]})
            old = previous["evidence"]
            for field in ("serial_number", "mac", "model", "vendor", "firmware"):
                if any(field in (item.get("identity_conflicts") or {}) for item in (old, evidence)):
                    continue
                a, b = normalized(field, old.get(field)), normalized(field, evidence.get(field))
                if field == "model" and a != b and same_modbus_product(old, evidence):
                    continue
                if a != b:
                    kind = "changed" if a and b else "unavailable" if a else "available"
                    events.append({"kind": "attribute_" + kind, "field": field,
                                   "before": old.get(field), "after": evidence.get(field)})
            events.extend(components.changes(old, evidence))
        if evidence.get("identity_conflicts"):
            events.append({"kind": "identity_conflict", "fields": sorted(evidence["identity_conflicts"])})
        yield {**row, "events": events or [{"kind": "observed"}]}
        previous = row
