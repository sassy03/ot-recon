"""Read a bounded, credential-free export from an existing SNMP monitor."""

import hashlib
import ipaddress
import json
import re
from pathlib import Path

from ot_recon.core import instants, protocol_evidence

MAX_BYTES = 4 * 1024 * 1024
MAX_ROWS = 10000
FIELDS = protocol_evidence.FIELDS["SNMP"]
ALLOWED = {"ip", "observed_at", *FIELDS}


def _unique(pairs):
    row = dict(pairs)
    if len(row) != len(pairs):
        raise ValueError("Duplicate JSON key.")
    return row


def _field(name, value):
    if name == "sysUpTime":
        if type(value) is not int or not 0 <= value <= 4294967295:
            raise ValueError("Invalid TimeTicks.")
        return value
    if not isinstance(value, str) or not value.isprintable() or not value.strip() or len(value) > 255:
        raise ValueError("Invalid text.")
    value = value.strip()
    if name == "sysObjectID":
        if not re.fullmatch(r"[.]?[0-2](?:[.][0-9]{1,10}){1,127}", value):
            raise ValueError("Invalid object identifier.")
        arcs = [int(part) for part in value.lstrip(".").split(".")]
        if max(arcs) > 4294967295 or (arcs[0] < 2 and arcs[1] > 39):
            raise ValueError("Invalid object identifier.")
        return ".".join(map(str, arcs))
    return value


def load(path):
    """Validate the entire file before discovery. Errors never echo supplied values."""
    try:
        source = Path(path)
        if str(path).replace("\\", "/").startswith("//") or not source.is_file():
            raise ValueError("Expected a local file.")
        with source.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
    except (OSError, ValueError):
        raise ValueError("SNMP inventory must be a readable local file.") from None
    if len(raw) > MAX_BYTES:
        raise ValueError("SNMP inventory exceeds 4 MiB.")
    try:
        rows = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        raise ValueError("Invalid SNMP inventory JSON or duplicate key.") from None
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_ROWS:
        raise ValueError("Expected an SNMP inventory array of 1 to 10000 records.")
    result = {}
    for number, row in enumerate(rows, 1):
        try:
            if not isinstance(row, dict) or set(row) - ALLOWED:
                raise ValueError
            if not isinstance(row["ip"], str) or "%" in row["ip"]:
                raise ValueError
            ip = str(ipaddress.ip_address(row["ip"]))
            stamp = instants.iso(instants.parse(row["observed_at"]))
            fields = {k: _field(k, row[k]) for k in FIELDS if k in row}
            if not fields or ip in result:
                raise ValueError
            result[ip] = (stamp, fields)
        except (KeyError, ValueError, TypeError):
            raise ValueError(f"Invalid SNMP inventory record {number}. Check fields, timestamp and unique IP.") from None
    return result, hashlib.sha256(raw).hexdigest()


def attach(hosts, inventory):
    """Join by address only after discovery and assessment. Never create hosts."""
    rows, digest = inventory
    matched = 0
    for host in hosts:
        item = rows.get(str(ipaddress.ip_address(host["ip"])))
        if item is not None:
            stamp, fields = item
            protocol_evidence.record(host, "SNMP", fields, "import:snmp-monitor", timestamp=stamp)
            matched += 1
    return {"sha256": digest, "records": len(rows), "matched_hosts": matched}

