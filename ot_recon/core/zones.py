# ot_recon/core/zones.py
#
# IEC 62443 zones and conduits: does the traffic actually respects the
# segmentation the site says it has?
#
# `zones` maps a zone name to the networks that belong to it; `conduits`
# declares which zone may reach which, on which ports. With a capture in hand
# (passive mode) every observed cross-zone flow is checked against that policy,
# which is the difference between "you have a firewall" and "here is traffic
# that crosses a boundary you never approved".
#
# Findings use the same dict shape as the risk engine, so segmentation results
# land in the existing console table, HTML report, CSV and JSON with no special
# casing.

import ipaddress


_SEVERITY_DEFAULT_REMEDIATION = {
    "critical": "Block the flow now and treat the boundary as compromised until reviewed.",
    "high": "Add an explicit conduit for this path and port, or block it at the boundary.",
    "medium": "Document the host in the zone model so its reachability is governed.",
    "low": "Extend the zone model to cover this host.",
    "info": "No action required.",
}

_IMPACT = {
    "critical": "Traffic crosses a trusted boundary on a port with no declared conduit.",
    "high": "Traffic crosses a zone boundary that the conduit model does not permit.",
    "medium": "An asset is outside the zone model, so its reachability is unmanaged.",
    "low": "An asset is outside the zone model, so its reachability is unmanaged.",
    "info": "Context only.",
}

_LIKELIHOOD = {
    "critical": "Observed",
    "high": "Observed",
    "medium": "Structural",
    "low": "Structural",
    "info": "Observed",
}


def load_policy(config):
    """Normalise `zones` and `conduits` config into a policy dict, or None."""

    zones_raw = (config or {}).get("zones") or {}
    conduits_raw = (config or {}).get("conduits") or []

    zones = {}

    for name, networks in zones_raw.items():
        parsed = []
        for network in networks if isinstance(networks, (list, tuple)) else [networks]:
            try:
                parsed.append(ipaddress.ip_network(str(network), strict=False))
            except ValueError:
                continue
        if parsed:
            zones[str(name)] = parsed

    if not zones:
        return None

    conduits = []

    for conduit in conduits_raw:
        if not isinstance(conduit, dict):
            continue

        source = conduit.get("from")
        target = conduit.get("to")

        if not source or not target:
            continue

        ports = conduit.get("ports") or []

        conduits.append({
            "from": str(source),
            "to": str(target),
            "ports": {int(port) for port in ports if str(port).isdigit()},
        })

    return {"zones": zones, "conduits": conduits}


def assign(hosts, policy):
    """Tag each host with its zone name and return per-host policy findings."""

    findings = []

    for host in hosts:
        zone = zone_of(host.get("ip"), policy)
        host["zone"] = zone

        if zone is None:
            findings.append(_finding(
                "Host is not covered by any configured zone",
                "low",
                evidence=f"{host.get('ip')} belongs to no configured zone network",
                recommendation="Add the missing network to `zones` so its traffic is governed.",
                ip=host.get("ip"), rule_id="zone.unassigned",
            ))

    return findings


def zone_of(ip, policy):

    if not ip or not policy:
        return None

    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None

    # Overlapping definitions are normal (a /8 site containing /16 process
    # cells): the most specific network wins, never whichever is listed first.
    best = None
    best_prefix = -1

    for name, networks in policy["zones"].items():
        for network in networks:
            if network.version != address.version or address not in network:
                continue
            if network.prefixlen > best_prefix:
                best, best_prefix = name, network.prefixlen

    return best


def evaluate(hosts, policy, flows=None):
    """Return {"findings", "notes", "summary"} for the configured policy.

    `flows` are observed conversations ({src, dst, port, transport, packets});
    without them the conduit model cannot be verified and that is reported as
    a note rather than silently passing.
    """

    if not policy:
        return None

    findings = assign(hosts, policy)
    notes = []

    allowed_pairs = {(c["from"], c["to"]) for c in policy["conduits"]}
    violations = []
    observed = set()
    crossings = 0

    for flow in flows or []:

        if flow.get("port") is None:
            continue

        source_zone = zone_of(flow.get("src"), policy)
        target_zone = zone_of(flow.get("dst"), policy)

        if source_zone is None or target_zone is None or source_zone == target_zone:
            continue

        crossings += 1
        matches = _matching(policy, flow, source_zone, target_zone)
        if matches:
            observed.update(matches)
            continue

        violations.append((flow, source_zone, target_zone))

    for flow, source_zone, target_zone in violations:

        declared = (source_zone, target_zone) in allowed_pairs
        severity = "high" if declared else "critical"

        evidence = flow.get("evidence") or (
            f"{flow.get('packets', 1)} packet(s) {flow['src']} -> {flow['dst']}"
            f":{flow['port']}/{flow.get('transport') or 'any'}"
        )

        findings.append(_finding(
            "Undeclared conduit: "
            f"{source_zone} -> {target_zone} on {flow['port']}/{flow.get('transport') or 'any'}"
            + ("" if declared else " (no conduit between these zones at all)"),
            severity,
            evidence=evidence,
            recommendation=_SEVERITY_DEFAULT_REMEDIATION[severity],
            related_ports=[flow["port"]],
            ip=flow.get("dst"), rule_id="zone.conduit",
            subject=[flow.get("src"), flow.get("dst"), flow["port"], flow.get("transport")],
        ))

    if not flows:
        notes.append(
            "No cross-zone traffic was observed, so declared conduits could not be "
            "verified against real flows; use `ot-recon passive --pcap <capture>` "
            "for capture-based conduit verification."
        )

    summary = {
        "zones": {name: len([h for h in hosts if h.get("zone") == name]) for name in policy["zones"]},
        "unzoned": len([h for h in hosts if not h.get("zone")]),
        "conduits_declared": len(policy["conduits"]),
        "flows_checked": len(flows or []),
        "violations": len(violations),
    }

    return {"findings": findings, "notes": notes, "summary": summary,
            "observed": sorted(observed), "crossings": crossings}


def annotate(hosts, scan_ctx, policy, flows=None):
    """Attach segmentation findings to hosts and the summary to scan_ctx."""

    result = evaluate(hosts, policy, flows=flows)

    if result is None:
        return None

    host_by_ip = {host.get("ip"): host for host in hosts}

    for finding in result["findings"]:
        target = _finding_target(finding, host_by_ip)
        if target is not None:
            target.setdefault("risks", []).append(finding)
        else:
            scan_ctx.setdefault("segmentation_findings", []).append(finding)

    scan_ctx["segmentation"] = result["summary"]
    scan_ctx["segmentation_notes"] = result["notes"]

    return result


def _matching(policy, flow, source_zone, target_zone):
    port = int(flow["port"])
    return [i for i, c in enumerate(policy["conduits"])
            if c["from"] == source_zone and c["to"] == target_zone
            and (not c["ports"] or port in c["ports"])]


def _permitted(policy, flow, source_zone, target_zone):
    return bool(_matching(policy, flow, source_zone, target_zone))


def _finding_target(finding, host_by_ip):
    """The host a finding belongs to: its recorded IP, never a substring guess."""

    return host_by_ip.get(finding.get("ip"))


def _finding(text, severity, evidence="", recommendation=None, related_ports=None, ip=None,
             *, rule_id, subject=None):

    return {
        "finding": text,
        "rule_id": rule_id,
        "subject": subject,
        "severity": severity.capitalize(),
        "cve": None,
        "advisory": None,
        "impact": _IMPACT.get(severity, "Low"),
        "likelihood": _LIKELIHOOD.get(severity, "Low"),
        "recommendation": recommendation or _SEVERITY_DEFAULT_REMEDIATION.get(severity, "Review."),
        "remediation_priority": "P1" if severity == "critical" else "P2" if severity == "high" else "P3",
        "related_ports": list(related_ports or []),
        "detection": "observed",
        "source": "segmentation",
        "evidence": evidence,
        "ip": ip,
    }
