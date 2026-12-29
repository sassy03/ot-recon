"""Derive finding reviews from retained assessments without writing synthetic decisions."""

from collections import Counter
from dataclasses import dataclass
import ipaddress

from . import advisories, components, evidence, history, identity, instants, reconciliation, vendors


def _key(risk):
    rule = risk.get("rule_id")
    if risk.get("cve"):
        rule = "cve:" + ",".join(sorted(x.strip() for x in risk["cve"].split(",")))
    if not isinstance(rule, str) or not rule.strip():
        return None
    return evidence.digest([rule, risk.get("slot"), risk.get("subject")])


def _stable(value):
    """Ignore observation bookkeeping, retaining the reported values and their sources."""
    if isinstance(value, dict):
        return {k: _stable(v) for k, v in value.items()
                if k not in ("first_seen", "last_seen", "count")}
    if isinstance(value, list):
        return sorted((_stable(v) for v in value), key=evidence.digest)
    return value


def _host_basis(scan, host):
    inventory = components.inventory(host) or {}
    protocols = host.get("protocol_evidence") or {}
    protocol_data = {}
    for name, entry in protocols.items():
        flags = sorted(k for k, v in entry.get("counts", {}).items() if v)
        protocol_data[name] = [flags, _stable(entry.get("observations"))]
    coverage = host.get("coverage") or {}
    capture = ((scan.get("passive") or {}).get("quality") or {}).get("warnings")
    checks = sorted((c.get("check", ""), c.get("status", "")) for c in coverage.get("checks") or [])
    if any(isinstance(r, dict) and r.get("advisory_evidence") for r in host.get("risks") or []):
        checks = sorted((label.replace("(cached NVD)", "(live NVD)"), state) for label, state in checks)
    fields = {f: identity.normalized(f, host.get(f)) for f in identity.FIELDS}
    basis = {
        "assessment settings, rules or policy": [scan.get("assessment"), scan.get("site_configuration")],
        "asset identity or firmware": [fields, host.get("type"), host.get("zone")],
        "identity sources": _stable(host.get("identity_evidence")),
        "component evidence": _stable(inventory),
        "protocol evidence": protocol_data,
        "coverage": [coverage.get("status"), sorted(coverage.get("gaps") or []), checks, capture],
        "scoring model": (host.get("score_explanation") or {}).get("model"),
    }
    issues = []
    if not scan.get("assessment"):
        issues.append("Assessment fingerprint unavailable")
    if coverage.get("status") not in ("full", "partial", "limited", "n/a"):
        issues.append("Coverage unavailable")
    if host.get("identity_conflicts") or any(item.get("conflicts") for item in inventory.get("items", [])):
        issues.append("Conflicting identity or component evidence")
    if inventory.get("truncated") or any(set(flags) & {"conflicting", "overflow"}
                                        for flags, _ in protocol_data.values()):
        issues.append("Conflicting or truncated evidence")
    return {k: evidence.digest(v) for k, v in basis.items()}, issues


def _finding_basis(host, risk, index):
    codes = {s.strip() for s in (risk.get("cve") or "").split(",") if s.strip()}
    matches = [r for r in host.get("cve_applicability") or []
               if codes.intersection(r.get("cve_ids") or [r.get("cve")])]
    parts = (host.get("score_explanation") or {}).get("contributions") or []
    scoring = [{k: v for k, v in part.items() if k != "index"}
               for part in parts if part.get("index") == index]
    ports = set(risk.get("related_ports") or [])
    services = [service for field in ("services", "ot_ports") for service in host.get(field) or []
                if isinstance(service, dict) and service.get("port") in ports]
    # Explanations are derived from the evidence already compared here.
    raw = {k: v for k, v in risk.items() if k != "applicability_evidence"}
    matches = [{k: v for k, v in row.items() if k != "applicability_evidence"} for row in matches]
    return {"finding evidence": evidence.digest(advisories.review_basis(raw)),
            "related services": evidence.digest(_stable(services)),
            "applicability": evidence.digest(_stable(matches)),
            "scoring basis": evidence.digest(scoring)}


@dataclass
class Observation:
    asset: tuple
    basis: dict
    issues: list
    decision: dict | None


def _observations(db, snapshot, name, scope, addresses):
    scan = snapshot["scan"]
    hosts = snapshot["hosts"]
    identities = [reconciliation.identifiers(h) for h in hosts]
    counts = Counter((f, ids[f]) for ids in identities for f in ("serial_number", "mac") if ids[f])
    ips = Counter(h.get("ip") for h in hosts)
    decisions = {}
    for event in db.execute("""SELECT finding, revision, state, operator, recorded, note
            FROM decisions WHERE scope=? ORDER BY revision""", (scope,)):
        decisions[event["finding"]] = dict(event)
    result = {}
    for h, (host, ids) in enumerate(zip(hosts, identities)):
        ip = host.get("ip")
        if ip not in addresses or ips[ip] != 1:
            continue
        asset = (ids["vendor"], ids["serial_number"])
        if not all(asset) or vendors.br_status(host) == "unconfirmed":
            continue
        basis, issues = _host_basis(scan, host)
        if any(counts[f, ids[f]] > 1 for f in ("serial_number", "mac")):
            continue
        if ids.get("conflict"):
            issues.append("Conflicting asset identifiers")
        risks = host.get("risks") or []
        keys = [_key(r) if isinstance(r, dict) else None for r in risks]
        frequency = Counter(keys)
        for i, key in enumerate(keys):
            if not key or frequency[key] != 1:
                continue
            event = decisions.get(evidence.digest([scope, h, i]))
            if event:
                event.update(snapshot=name, finished=scan["finished"])
            result[ip, key] = Observation(asset, {**basis, **_finding_basis(host, risks[i], i)}, issues, event)
    return result


def _derive(current, key, timeline):
    reasons = list(current.issues)
    for observations in timeline:
        prior = observations.get(key)
        if not prior:
            reasons.append("Finding or asset absent or ambiguous in an intervening assessment")
            continue
        if prior.asset != current.asset:
            return None
        reasons.extend(prior.issues)
        reasons.extend("Changed " + k for k in current.basis if current.basis[k] != prior.basis[k])
        if prior.decision:
            source = prior.decision
            state = source["state"]
            if reasons and state not in ("needs_evidence", "reopened"):
                state = "reopened"
            result = dict(source=source, state=state, reasons=list(dict.fromkeys(reasons)))
            result["token"] = evidence.digest(result)
            return result
    return None


def project(db, snapshot, name, scope, rows):
    """Read each retained file once. Keep comparisons only for the requested subjects."""
    scan = snapshot.get("scan") or {}
    if not scan.get("finished") or not history.assessment_series(scan) or not rows:
        return {}
    if not db.execute("SELECT 1 FROM decisions LIMIT 1").fetchone():
        return {}
    finish = instants.parse(scan["finished"])
    addresses = {r["ip"] for r in rows if r["ip"]}
    for ip in list(addresses):
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            addresses.discard(ip)
    current = _observations(db, snapshot, name, scope, addresses)
    if not current:
        return {}
    timeline = {}
    for path in history.list_snapshots():
        if path.name == name or path.is_symlink() or path.stat().st_nlink != 1:
            continue
        earlier = history.load_current_snapshot(path)
        previous = earlier.get("scan") or {}
        if history.assessment_series(previous) != history.assessment_series(scan):
            continue
        stamp = instants.parse(previous["finished"])
        if stamp > finish:
            continue
        if stamp == finish or stamp in timeline:
            # Never order simultaneous runs by filenames.
            timeline[stamp] = {}
            if stamp == finish:
                raise ValueError("Ambiguous assessment order")
            continue
        old_scope = evidence.digest([path.name, history.prior_identity(earlier)])
        prior = _observations(db, earlier, path.name, old_scope, addresses)
        timeline[stamp] = {k: v for k, v in prior.items() if k in current}
    ordered = [timeline[stamp] for stamp in sorted(timeline, reverse=True)]
    result = {}
    for row in rows:
        host = snapshot["hosts"][row["host"]]
        key = row["ip"], _key(host["risks"][row["index"]])
        if key in current:
            link = _derive(current[key], key, ordered)
            if link:
                result[row["id"]] = link
    return result
