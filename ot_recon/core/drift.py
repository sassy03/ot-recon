# ot_recon/core/drift.py
#
# Turns a snapshot diff into prioritised drift events.
#
# history.diff_snapshots() answers "what is different"; this module answers
# "which differences matter". A new unknown device on an OT segment, firmware
# that changed under a PLC, or a new KEV-listed finding are not the same weight
# as a port that closed, and a scheduler needs to act on the first three only.
#
# Event severities use the same vocabulary as the risk engine, lower case:
# critical > high > medium > low > info.

from ot_recon.core import assurance
from ot_recon.core.enricher import load_port_map

_SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")

_FINDING_SEVERITY = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "info",
    "information": "info",
}

_OT_PROTOCOLS = {
    "S7", "Modbus", "EtherNet/IP", "OPC UA", "DNP3", "PROFINET",
    "IEC 60870-5-104", "BACnet", "SNMP",
}


def evidence_notes(change):
    """Shared wording for qualified observations in reports and drift events."""
    for field, delta in change.get("identity_conflict_changes", {}).items():
        if delta["after"]:
            values = " | ".join(map(str, delta["after"]))
            yield "identity_conflict", f"Identity conflict for {field}: {values}"
        else:
            yield "identity_conflict_unobserved", f"Conflict no longer observed for {field}"
    for field in change.get("identity_unavailable", []):
        yield "identity_unavailable", f"{field} unavailable in latest assessment"
    for field, value in change.get("identity_observed", {}).items():
        yield "identity_observed", f"{field} newly observed: {value}"
    for key, kind, label in (
        ("unassessed_ports", "port_unassessed", "Port status unverified"),
        ("no_longer_open", "port_not_observed_open", "No longer observed open"),
    ):
        if change.get(key):
            yield kind, label + ": " + ", ".join(f"{p}/{t}" for p, t in change[key])
    for finding in change.get("unverified_findings", []):
        yield "resolution_unverified", f"Resolution unverified: {_finding_title(finding)}"


def analyse(diff, new_hosts, *, include_fields=False):
    """Return {"events": [...], "counts": {...}, "worst": "high"|None}."""

    by_ip = {host.get("ip"): host for host in new_hosts or []}
    port_map = load_port_map()

    events = []

    for ip in diff.get("new_hosts", []):
        host = by_ip.get(ip, {})
        protocols = _protocols(host)
        severity = "high" if protocols or host.get("ot_ports") else "medium"
        events.append({
            "kind": "new_device",
            "severity": severity,
            "ip": ip,
            "summary": f"new device {_describe(host)}",
        })

    for ip in diff.get("removed_hosts", []):
        events.append({
            "kind": "device_missing",
            "severity": "medium",
            "ip": ip,
            "summary": "device no longer seen (powered down, moved or replaced)",
        })

    for ip in diff.get("unobserved_hosts", []):
        events.append({"kind": "device_unobserved", "severity": "info", "ip": ip,
                       "summary": "Device not observed in latest assessment"})

    for ip, change in diff.get("host_changes", {}).items():
        for kind, summary in evidence_notes(change):
            severity = "medium" if kind == "identity_conflict" else "info"
            events.append({"kind": kind, "severity": severity, "ip": ip, "summary": summary})


        firmware = change.get("firmware_change")
        if firmware:
            events.append({
                "kind": "firmware_change",
                **({"attribute": "firmware"} if include_fields else {}),
                "severity": "high",
                "ip": ip,
                "summary": f"firmware changed {firmware[0] or 'unknown'} -> {firmware[1] or 'unknown'}",
            })

        for field in ("vendor_change", "model_change", "serial_number_change"):
            for old, new in [change.get(field)] if change.get(field) else []:
                events.append({
                    "kind": "identity_change",
                    **({"attribute": field.removesuffix("_change")} if include_fields else {}),
                    "severity": "high",
                    "ip": ip,
                    "summary": f"{field.split('_')[0]} changed {old or 'unknown'} -> {new or 'unknown'}",
                })

        new_ports = change.get("new_ports") or []
        if new_ports:
            ot_ports = [
                port for port, _transport in new_ports
                if _is_ot(port, port_map)
            ]
            events.append({
                "kind": "new_port",
                "severity": "high" if ot_ports else "medium",
                "ip": ip,
                "summary": "new open port(s): " + ", ".join(
                    f"{port}/{_transport}" for port, _transport in new_ports
                ),
            })

        closed_ports = change.get("closed_ports") or []
        if closed_ports:
            events.append({
                "kind": "closed_port",
                "severity": "info",
                "ip": ip,
                "summary": "port(s) no longer open: " + ", ".join(
                    f"{port}/{_transport}" for port, _transport in closed_ports
                ),
            })

        for finding in change.get("new_findings") or []:
            events.append({
                "kind": "new_finding",
                "severity": _finding_severity(finding),
                "ip": ip,
                "summary": f"new finding: {_finding_title(finding)}",
            })

        for finding in change.get("resolved_findings") or []:
            events.append({
                "kind": "resolved_finding",
                "severity": "info",
                "ip": ip,
                "summary": f"finding no longer present: {_finding_title(finding)}",
            })

        severity_change = change.get("severity_change")
        if severity_change:
            old, new = severity_change
            worsened = _rank(new) > _rank(old)
            events.append({
                "kind": "severity_change",
                "severity": "medium" if worsened else "info",
                "ip": ip,
                "summary": f"host severity {old or 'unknown'} -> {new or 'unknown'}",
            })

    events.sort(key=lambda e: (-_rank(e["severity"]), e["ip"], e["kind"]))

    counts = {severity: 0 for severity in _SEVERITY_ORDER}
    for event in events:
        counts[event["severity"]] = counts.get(event["severity"], 0) + 1

    worst = max((e["severity"] for e in events), key=_rank, default=None)

    result = {"events": events, "counts": counts, "worst": worst}
    if diff.get("assurance"):
        result["assurance"] = diff["assurance"]
    if diff.get("limitations"):
        result["limitations"] = diff["limitations"]
    return result


def at_least(events_result, threshold):
    """True when the drift reaches `threshold` (or any drift for 'none')."""

    threshold = (threshold or "none").lower()

    if threshold == "none":
        return False

    worst = events_result.get("worst")

    return worst is not None and _rank(worst) >= _rank(threshold)


def format_lines(result):
    """One console line per event, worst first; empty when nothing drifted."""

    notes = [f"[i] Limited comparison: {reason}" for reason in result.get("limitations", [])]
    if result.get("assurance"):
        notes.append(assurance.summary(result["assurance"]))
    review = result.get("review")
    if review:
        notes.append(f"[i] Approved baseline {review['baseline']} | "
                     f"{review['pending']} pending, {review['acknowledged']} acknowledged")
    if not result.get("events") and result.get("assurance"):
        return notes + ["[+] No host drift events."]
    if not result.get("events") and notes:
        return notes + ["[+] No differences observed in available evidence."]
    if not result.get("events"):
        return ["[+] No drift: nothing changed since the baseline."]

    lines = notes + [
        f"[!] {len(result['events'])} change(s) since the baseline "
        f"(worst: {result['worst']})"
    ]

    for event in result["events"]:
        lines.append(f"  [{event['severity'].upper():<8}] {event['ip']:<15} {event['summary']}")

        if review:
            ack = event["acknowledgement"]
            decision = f"acknowledged by {ack['operator']} at {ack['at']}: {ack['note']}" if ack else "pending"
            windows = ", ".join(map(str, event["window_ids"]))
            maintenance = event["maintenance"] + (f" ({windows})" if windows else "")
            lines.append(f"    {event['event_id']} | {event['kind']} | maintenance {maintenance} | {decision}")

    return lines


def _protocols(host):

    names = set(host.get("passive_protocols") or [])

    for port in host.get("ot_ports") or []:
        protocol = port.get("protocol")
        if protocol:
            names.add(protocol)

    return {name for name in names if name in _OT_PROTOCOLS}


def _describe(host):

    parts = [
        host.get("vendor"),
        host.get("model") or host.get("type"),
    ]

    protocols = sorted(_protocols(host))
    if protocols:
        parts.append("speaking " + ", ".join(protocols))

    detail = ", ".join(str(p) for p in parts if p)

    return f"({detail})" if detail else "with no identity evidence"


def _is_ot(port, port_map):

    entry = port_map.get(port)

    if entry:
        return entry.get("protocol") in _OT_PROTOCOLS

    return port in (102, 502, 2222, 4840, 20000, 44818, 47808)


def _finding_title(finding):

    return finding.get("finding") or finding.get("title") or "unnamed"


def _finding_severity(finding):

    if finding.get("kev"):
        return "critical"

    return _FINDING_SEVERITY.get(str(finding.get("severity", "")).lower(), "medium")


def _rank(severity):

    try:
        return _SEVERITY_ORDER.index(str(severity).lower())
    except ValueError:
        return 0
