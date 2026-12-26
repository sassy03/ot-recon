"""Read-only assessment quality from one saved snapshot. Never rescore history."""

from . import components, identity, vendors

FIELDS = ("vendor", "model", "firmware", "serial_number", "mac")
STATES = ("observed", "inferred", "recorded", "missing", "conflict")
COVERAGE = ("full", "partial", "limited", "n/a", "unknown")


def _mapping(value):
    return value if isinstance(value, dict) else {}


def _list(value):
    return value if isinstance(value, list) else []


def _strings(value):
    return [s for s in _list(value) if isinstance(s, str) and s.strip()]


def _text(value):
    return str(value) if type(value) in (str, int, float) else ""


def _attribute(host, field, conflicts):
    value = _text(host.get(field))
    selected = identity.normalized(field, value)
    observations = []
    observed, inferred = set(), set()
    for row in _list(_mapping(host.get("identity_evidence")).get(field)):
        row = _mapping(row)
        raw = _text(row.get("value"))
        key = identity.normalized(field, raw)
        kind = row.get("kind")
        if key and kind in ("observed", "inferred"):
            (observed if kind == "observed" else inferred).add(key)
            observations.append({"kind": kind, "value": raw,
                                 "source": identity.source_label(row) if _text(row.get("source")) else ""})

    if field in conflicts or len(observed) > 1 or (selected and observed and selected not in observed):
        state = "conflict"
    elif not selected:
        state = "missing"
    elif field == "vendor" and vendors.br_status(host) == "unconfirmed":
        state = "inferred"
    elif selected in observed:
        state = "observed"
    elif selected in inferred:
        state = "inferred"
    else:
        state = "recorded"
    return dict(value=value if selected else "", state=state, evidence=observations)


def _reviews(host):
    explanation = _mapping(host.get("score_explanation"))
    parts = explanation.get("contributions")
    risks = _list(host.get("risks"))
    reviews = []
    complete = isinstance(parts, list)
    for part in _list(parts):
        part = _mapping(part)
        if part.get("state") not in ("eligible", "excluded", "review"):
            complete = False
        if part.get("state") != "review":
            continue
        index = part.get("index")
        risk = _mapping(risks[index]) if type(index) is int and 0 <= index < len(risks) else {}
        # Older exports may have reordered findings. Never attach unrelated text.
        rule = _text(part.get("rule"))
        # evidence.identify adds the canonical CVE rule after scoring.
        cve = _text(risk.get("cve"))
        canonical = "cve:" + ",".join(sorted(code.strip() for code in cve.split(",")))
        matches_cve = rule == cve and risk.get("rule_id") == canonical
        if not rule or (not matches_cve and rule != (risk.get("rule_id") or cve or risk.get("finding"))):
            risk = {}
        reviews.append(dict(index=index if risk else None, rule=rule, finding=_text(risk.get("finding")), cve=_text(risk.get("cve")),
                            slot=_text(risk.get("slot")), severity=_text(part.get("severity")), reason=_text(part.get("reason"))))
    count = explanation.get("review_count")
    return reviews, complete and type(count) is int and count == len(reviews)


def _asset(host):
    coverage = _mapping(host.get("coverage"))
    status = coverage.get("status")
    gaps = _strings(coverage.get("gaps"))
    if status not in COVERAGE or (status == "full" and (gaps or coverage.get("gaps") != [])):
        status = "unknown"
    conflicts = {key: [_text(v) for v in _list(values)]
                 for key, values in _mapping(host.get("identity_conflicts")).items() if values}
    attributes = {f: _attribute(host, f, conflicts) for f in FIELDS}
    for field, attr in attributes.items():
        if attr["state"] == "conflict":
            conflicts.setdefault(field, [r["value"] for r in attr["evidence"] if r["kind"] == "observed"])
    for protocol, entry in _mapping(host.get("protocol_evidence")).items():
        count = _mapping(_mapping(entry).get("counts")).get("conflicting")
        if type(count) is int and count > 0:
            fields = sorted({field for row in _list(entry.get("observations"))
                             for field in _strings(_mapping(row).get("conflicting_fields"))})
            detail = " / " + ", ".join(fields) if fields else ""
            conflicts["Protocol / " + protocol] = [f"{count} conflicting observations" + detail]
    inventory = components.inventory(host) or {}
    for item in inventory.get("items", []):
        for field, values in item["conflicts"].items():
            conflicts[f"{item['kind']} / {item['id']} / {field}"] = values
    gaps.extend("Unresolved component: " + label for label in inventory.get("unresolved", []))
    if inventory.get("truncated"):
        gaps.append("Component evidence truncated.")
    checks = [{key: _text(row.get(key)) for key in ("check", "status", "detail")}
              for row in _list(coverage.get("checks")) if isinstance(row, dict)]
    reviews, known = _reviews(host)
    return dict(ip=_text(host.get("ip")), zone=_text(host.get("zone")), type=_text(host.get("type")),
                coverage=status, checks=checks, gaps=gaps, attributes=attributes, conflicts=conflicts,
                reviews=reviews, review_complete=known)


def assess(snapshot):
    scan = _mapping(snapshot.get("scan"))
    coverage = _mapping(scan.get("coverage"))
    gaps = _strings(coverage.get("gaps"))
    quality = _mapping(_mapping(scan.get("passive")).get("quality"))
    for warning in _strings(quality.get("warnings")):
        if "Capture quality: " + warning not in gaps:
            gaps.append("Capture quality: " + warning)

    assets = [_asset(host) for host in snapshot["hosts"]]
    counts = dict.fromkeys(COVERAGE, 0)
    matrix = {f: dict.fromkeys(STATES, 0) for f in FIELDS}
    for asset in assets:
        counts[asset["coverage"]] += 1
        for field, attr in asset["attributes"].items():
            matrix[field][attr["state"]] += 1
    return dict(assets=assets, coverage=counts, matrix=matrix, gaps=gaps, notes=_strings(coverage.get("notes")),
                scan_coverage_recorded=isinstance(coverage.get("gaps"), list),
                conflicted_hosts=sum(bool(a["conflicts"]) for a in assets),
                pending=sum(len(a["reviews"]) for a in assets),
                incomplete_reviews=sum(not a["review_complete"] for a in assets))
