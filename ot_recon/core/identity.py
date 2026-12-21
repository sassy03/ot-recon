"""Host identity observations, independent of legacy field selection."""

from datetime import datetime, timedelta, timezone


FIELDS = ("vendor", "model", "firmware", "serial_number", "device_type",
          "component_name", "mlfb", "mac")


def normalized(field, value):
    text = " ".join(str(value if value is not None else "").split())
    if text.casefold() in {"", "-", "unknown", "n/a", "unavailable", "not available"}:
        return ""
    # Preserve case and leading zeroes on device identifiers and firmware.
    return text.casefold() if field in ("vendor", "mac", "device_type") else text


def capture_time_ns(ns):
    """UTC ISO time without a float round-trip or platform localtime limits."""
    if ns is None:
        return None
    seconds, fraction = divmod(ns, 1_000_000_000)
    instant = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=seconds)
    digits = f"{fraction:09d}" if fraction % 1000 else f"{fraction // 1000:06d}"
    return f"{instant.date().isoformat()}T{instant.time().isoformat()}.{digits}+00:00"


def capture_time(ts):
    return capture_time_ns(round(ts * 1_000_000_000)) if ts else None


class Observations:
    """One collector per host and run. Keep exact source values for audit."""

    def __init__(self):
        self._rows = {}

    def active(self, source, values, *, inferred=()):
        now = datetime.now(timezone.utc).isoformat(timespec="microseconds")
        self.record(source, values, now, inferred=inferred)

    def record(self, source, values, timestamp, *, inferred=(), interface=None):
        for field in FIELDS:
            value = values.get(field)
            if not normalized(field, value):
                continue
            kind = "inferred" if field in inferred else "observed"
            key = (field, source, kind, str(value), interface)
            row = self._rows.setdefault(key, {
                "value": value, "source": source, "kind": kind, "count": 0,
                "first_seen": timestamp, "last_seen": timestamp,
            })
            if interface is not None:
                row.update(section=interface[0], interface=interface[1])
            row["count"] += 1
            if timestamp:
                row["first_seen"] = min(row["first_seen"] or timestamp, timestamp)
                row["last_seen"] = max(row["last_seen"] or timestamp, timestamp)

    def attach(self, host):
        evidence, observed = {}, {}
        for (field, _, kind, _, _), row in self._rows.items():
            evidence.setdefault(field, []).append(row)
            if kind == "observed":
                key = normalized(field, row["value"])
                observed.setdefault(field, {}).setdefault(key, row["value"])
        host["identity_evidence"] = evidence
        host["identity_conflicts"] = {
            field: [values[key] for key in sorted(values)]
            for field, values in observed.items() if len(values) > 1
        }


def source_label(row):
    if "interface" in row:
        return f'{row["source"]} (section {row.get("section")}, interface {row["interface"]})'
    return row["source"]
