"""Directional service observations in recorded captures. No endpoint role inference."""
from datetime import datetime
from ipaddress import ip_address
import re

from .identity import capture_time_ns

FIELDS = ("src", "dst", "transport", "port", "section", "interface", "packets",
          "timed_packets", "first_seen", "last_seen")


class Observations:
    def __init__(self):
        self.rows = {}

    def add(self, key, interface, ns):
        # Interface IDs restart in each PCAPNG section. Never merge clocks or
        # assume equal addresses on different interfaces are the same asset.
        key = (*key, *(interface or (None, None)))
        if key not in self.rows:
            self.rows[key] = [0, 0, None, None]
        row = self.rows[key]
        row[0] += 1
        if ns is None:
            return
        row[1] += 1
        if row[2] is None or ns < row[2]:
            row[2] = ns
        if row[3] is None or ns > row[3]:
            row[3] = ns

    def finish(self):
        rows = []
        for key, (packets, timed, first, last) in self.rows.items():
            src, dst, port, transport, section, interface = key
            rows.append(dict(src=src, dst=dst, port=port, transport=transport,
                             section=section, interface=interface, packets=packets,
                             timed_packets=timed, first_seen=capture_time_ns(first),
                             last_seen=capture_time_ns(last)))
        rows.sort(key=lambda r: (-r["packets"], r["src"], r["dst"], r["transport"],
                                 r["port"], r["section"] if r["section"] is not None else -1,
                                 r["interface"] if r["interface"] is not None else -1))
        return {"version": 1, "selection": "service_destination", "flows": rows,
                "packets": sum(r["packets"] for r in rows)}


def recorded(scan):
    passive = (scan or {}).get("passive")
    return passive.get("communications") if isinstance(passive, dict) else None


def protocol_counts(scan):
    """Capture-wide host counts from the passive summary, independent of service rows."""
    if not scan or scan.get("mode") != "passive":
        return None
    passive = scan.get("passive")
    counts = passive.get("protocols") if isinstance(passive, dict) else None
    if not isinstance(counts, dict) or any(
        not isinstance(label, str) or not label.strip() or type(n) is not int or n < 0
        for label, n in counts.items()
    ):
        return None
    return dict(counts)


def projection(scan):
    """Allowlist the public fields. Keep extensions in the original snapshot."""
    data = recorded(scan)
    if data is None:
        return None
    return {"version": data["version"], "selection": data["selection"], "packets": data["packets"],
            "flows": [{key: row[key] for key in FIELDS} for row in data["flows"]]}


def count(scan):
    data = recorded(scan)
    if data is None:
        return None
    if not isinstance(data, dict) or not isinstance(data.get("flows"), list):
        raise ValueError("Missing communication rows.")
    return len(data["flows"])


def _time(value):
    # datetime alone discards the final three fractional digits.
    if not isinstance(value, str) or not re.fullmatch(
            r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.(?:\d{6}|\d{9})\+00:00", value):
        raise ValueError("Invalid communication timestamp.")
    datetime.fromisoformat(value[:26] + "+00:00")
    return value[:-6].ljust(29, "0")


def validate(data):
    if (not isinstance(data, dict) or type(data.get("version")) is not int or data["version"] != 1
            or data.get("selection") != "service_destination" or not isinstance(data.get("flows"), list)):
        raise ValueError("Invalid communication evidence format.")
    seen = set()
    total = 0
    for row in data["flows"]:
        if not isinstance(row, dict):
            raise ValueError("Invalid communication row.")
        src, dst = row["src"], row["dst"]
        if not isinstance(src, str) or not isinstance(dst, str):
            raise ValueError("Invalid communication addresses.")
        source, destination = ip_address(src), ip_address(dst)
        if source.version != destination.version:
            raise ValueError("Invalid communication addresses.")
        section, interface = row["section"], row["interface"]
        if (section, interface) != (None, None) and any(
                type(i) is not int or i < 0 for i in (section, interface)):
            raise ValueError("Invalid capture interface.")
        port, transport = row["port"], row["transport"]
        if type(port) is not int or not 0 <= port <= 65535 or transport not in ("tcp", "udp"):
            raise ValueError("Invalid communication service.")
        key = (source, destination, port, transport, section, interface)
        if key in seen:
            raise ValueError("Duplicate communication row.")
        seen.add(key)
        packets, timed = row["packets"], row["timed_packets"]
        if type(packets) is not int or type(timed) is not int or packets < 1 or not 0 <= timed <= packets:
            raise ValueError("Invalid communication counts.")
        total += packets
        first, last = row["first_seen"], row["last_seen"]
        if timed:
            start, end = _time(first), _time(last)
            if start > end or (timed == 1 and start != end):
                raise ValueError("Invalid communication time range.")
        elif first is not None or last is not None:
            raise ValueError("Untimed communication has timestamps.")
    if type(data.get("packets")) is not int or total != data["packets"]:
        raise ValueError("Incorrect communication packet total.")
