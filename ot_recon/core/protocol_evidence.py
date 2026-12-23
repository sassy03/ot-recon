"""Bounded metadata from existing identity observations."""

from datetime import datetime, timezone

from ot_recon.core.identity import source_label

MAX_ROWS = 32
FIELDS = {
    "SNMP": ("sysName", "sysDescr", "sysObjectID", "sysUpTime"),
    "Modbus": ("vendor", "product_code", "product_name", "model", "firmware"),
    "CIP": ("vendor_id", "vendor", "device_type_id", "device_type", "product_code", "product_name"),
    "S7": ("as_name", "module_name", "module_type", "mlfb", "mlfb_record_id"),
}
OUTCOMES = ("observed", "incomplete", "unsupported", "conflicting", "absent", "overflow")


class Rejected(dict):
    """Preserve the empty mapping contract while retaining a decoder outcome."""

    def __init__(self, reason):
        super().__init__()
        self.reason = reason


def _entry(host, protocol):
    evidence = host.setdefault("protocol_evidence", {})
    if protocol not in evidence:
        evidence[protocol] = {"counts": dict.fromkeys(OUTCOMES, 0), "observations": []}
    return evidence[protocol]


def note(host, protocol, outcome):
    _entry(host, protocol)["counts"][outcome] += 1


def record(host, protocol, values, source, *, timestamp=None, interface=None, slot=None):
    """Compare like fields only within a single endpoint or chassis slot."""
    if values is None:
        values = {}
    fields = {k: values[k] for k in FIELDS[protocol] if values.get(k) not in (None, "")}
    if not fields:
        note(host, protocol, getattr(values, "reason", "absent"))
        return
    if timestamp is None and not source.startswith("passive:"):
        timestamp = datetime.now(timezone.utc).isoformat(timespec="microseconds")
    entry = _entry(host, protocol)
    rows = entry["observations"]
    counts = entry["counts"]
    counts["observed"] += 1
    subject = {"source": source, "fields": fields}
    if slot is not None:
        subject["slot"] = slot
    if interface is not None:
        subject.update(section=interface[0], interface=interface[1])
    for row in rows:
        if row.get("slot") != slot or row.get("interface") != subject.get("interface"):
            continue
        if all(row.get(k) == v for k, v in subject.items()):
            row["count"] += 1
            if timestamp:
                row["first_seen"] = min(row["first_seen"] or timestamp, timestamp)
                row["last_seen"] = max(row["last_seen"] or timestamp, timestamp)
            return
    if len(rows) >= MAX_ROWS:
        counts["overflow"] += 1
        return
    differing = sorted({key for row in rows if row.get("slot") == slot
                        for key, value in fields.items()
                        if key in row["fields"] and row["fields"][key] != value})
    if differing:
        counts["conflicting"] += 1
        subject["conflicting_fields"] = differing
    rows.append(dict(subject, count=1, first_seen=timestamp, last_seen=timestamp))


def _modbus_labels(host):
    """Only use unambiguous evidence for the selected endpoint model."""
    entry = (host.get("protocol_evidence") or {}).get("Modbus") or {}
    counts = entry.get("counts", {})
    if host.get("identity_conflicts") or counts.get("overflow") or counts.get("conflicting"):
        return None
    sources = (host.get("identity_evidence") or {}).get("model") or []
    if not sources:
        return None
    for observation in sources:
        source = observation.get("source") or ""
        if observation.get("kind") != "observed" or observation.get("value") != host.get("model"):
            return None
        if source != "native-modbus-mei" and not source.startswith("passive:Modbus:"):
            return None
    labels = {}
    for row in entry.get("observations", []):
        for key in ("vendor", "product_code", "product_name", "model"):
            value = row.get("fields", {}).get(key)
            if value and labels.setdefault(key, value) != value:
                return None
    if not labels.get("product_code") or not host.get("model"):
        return None
    if not any(row.get("fields", {}).get("product_code") == labels["product_code"]
               and host["model"] in (row["fields"].get("product_code"), row["fields"].get("model"),
                                     row["fields"].get("product_name"))
               for row in entry["observations"]):
        return None
    return labels


def same_modbus_product(before, after):
    """Ignore only differences explained by code vs name/model selection."""
    a, b = _modbus_labels(before), _modbus_labels(after)
    if not a or not b or any(a[k] != b[k] for k in a.keys() & b.keys()):
        return False
    return a["product_code"] in (before["model"], after["model"])


def s7_records(host, values):
    if not values:
        note(host, "S7", getattr(values, "reason", "absent"))
        return
    stamp = datetime.now(timezone.utc).isoformat(timespec="microseconds")
    if values.get("mlfb"):
        order = {k: values.get(k) for k in ("mlfb", "mlfb_record_id")}
        record(host, "S7", order, "native-s7-szl:0x0011", timestamp=stamp)
    names = {"as_name": "0x0001", "module_name": "0x0002", "module_type": "0x0007"}
    records = values.get("component_records") or [(k, values[k]) for k in names if values.get(k)]
    for field, value in records:
        if field in names:
            record(host, "S7", {field: value}, "native-s7-szl:0x001C:" + names[field], timestamp=stamp)
    for status in (values.get("szl_status") or {}).values():
        if status == "no_reply":
            note(host, "S7", "absent")
        elif status == "incomplete":
            note(host, "S7", "incomplete")
        elif status in ("refused", "unrecognized_reply"):
            note(host, "S7", "unsupported")
    if "S7" not in host.get("protocol_evidence", {}):
        note(host, "S7", "absent")



def counts_text(counts):
    return ", ".join(f"{key} {counts[key]}" for key in OUTCOMES if counts.get(key)) or "No observations"


def describe(row):
    """Return plain text cells. Renderers escape them for their output medium."""
    subject = f"Slot {row['slot']}" if "slot" in row else "Endpoint"
    if row.get("source") == "import:snmp-monitor":
        subject = "Imported IP match"
    values = ", ".join(f"{key}={value}" for key, value in row["fields"].items())
    if row.get("source") == "import:snmp-monitor" and "sysUpTime" in row["fields"]:
        values += " (sysUpTime in hundredths of a second, management agent only)"
    if row.get("conflicting_fields"):
        values += " | Check " + ", ".join(row["conflicting_fields"])
    times = list(dict.fromkeys(v for v in (row.get("first_seen"), row.get("last_seen")) if v))
    return subject, values, source_label(row), str(row["count"]), " to ".join(times) or "Time unavailable"
