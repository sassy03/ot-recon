"""Local remediation decisions scoped to linked asset observations."""
import ipaddress
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone

from ot_recon.core import assets, evidence, history, instants

STATES = ("reviewed", "planned", "controlled", "accepted", "pending", "verified", "reopened")
LEVELS = ("low", "medium", "high", "critical")
SCHEDULED = ("planned", "controlled", "pending")


class StaleRemediation(ValueError):
    pass


def now():
    return datetime.now(timezone.utc).isoformat()


def retain(db, run, snapshot):
    # Replays can backfill records created before the register existed.
    fields = ("mode", "finished", "target", "scope", "excluded", "exclude_self", "tcp_ports", "udp_ports",
              "udp_scanned", "deep_inspection", "profile", "cve_live", "assessment")
    scan = snapshot.get("scan") or {}
    context = {k: scan[k] for k in fields if k in scan}
    for host in snapshot["hosts"]:
        keep = ("risks", "risk_score", "coverage", "identity_conflicts", "firmware", "vendor",
                "model", "serial_number", "ot_ports", "ports", "score_explanation")
        row = {key: host[key] for key in keep if key in host}
        row["ip"] = str(ipaddress.ip_address(host["ip"]))
        if not isinstance(row.get("risks", []), list) or any(
                not isinstance(item, dict) for item in row.get("risks", [])):
            raise ValueError("Invalid findings in snapshot.")
        db.execute("""INSERT OR IGNORE INTO assessments(observation,evidence)
                      SELECT id,? FROM observations WHERE run=? AND ip=?""",
                   (assets.dump({"hosts": [row], "scan": context}), run, row["ip"]))


def key(item):
    return item.get("finding_id") or evidence.digest(
        [item.get(name) for name in ("finding", "cve", "slot", "related_ports", "evidence")])


def verifiable(previous, latest, finding):
    a, b = previous["hosts"][0], latest["hosts"][0]
    if (a["ip"] != b["ip"] or "risks" not in b or a.get("identity_conflicts")
            or b.get("identity_conflicts") or finding.get("source") == "segmentation"):
        return False
    if not all(s.get("assessment") and history._mode(s) == "active"
               for s in (previous["scan"], latest["scan"])):
        return False
    try:
        if instants.parse(previous["scan"].get("finished")) >= instants.parse(latest["scan"].get("finished")):
            return False
    except ValueError:
        return False
    if any(a.get(k) != b.get(k) for k in ("vendor", "model", "serial_number")):
        return False
    changes = history.compare_snapshots(previous, latest)["host_changes"].get(a["ip"], {})
    return finding in changes.get("resolved_findings", [])


def register(db, site, asset, *, as_of=None):
    rows = db.execute("""SELECT o.id,a.evidence FROM observations o
        LEFT JOIN assessments a ON a.observation=o.id
        WHERE o.asset=? ORDER BY o.run""", (asset,)).fetchall()
    decisions = db.execute("""SELECT observation,kind,detail,recorded,operator FROM journal
        WHERE site=? AND asset=? AND kind IN ('criticality','disposition') ORDER BY id""",
                           (site, asset))
    linked = {r["id"] for r in rows}
    actions = defaultdict(list)
    level = None
    for row in decisions:
        detail = json.loads(row["detail"])
        if row["kind"] == "criticality":
            level = detail["level"]
        elif row["observation"] in linked and detail["source"] in linked:
            actions[detail["finding"]].append(dict(detail, operator=row["operator"], recorded=row["recorded"],
                                                    observation=row["observation"]))
    seen = {}
    latest = None
    for obs, raw in rows:
        latest = json.loads(raw) if raw else None
        if latest:
            risks = latest["hosts"][0].get("risks", [])
            counts = Counter(map(key, risks))
            for item in risks:
                seen[key(item)] = obs, item, latest, counts[key(item)]
    current = rows[-1]["id"] if rows else None
    findings = []
    instant = instants.parse(as_of or now())
    for identifier, (obs, item, prior, count) in sorted(seen.items()):
        events = actions[identifier]
        decision = events[-1] if events else None
        state = decision["state"] if decision else "observed"
        if state == "verified" and obs > decision["observation"]:
            state = "reopened"
        elif state == "accepted" and instants.parse(decision["until"]) <= instant:
            state = "expired"
        ready = bool(count == 1 and latest and obs != current and verifiable(prior, latest, item))
        work = next((e for e in reversed(events) if e["state"] != "accepted"), None)
        acceptance = next((e for e in reversed(events) if e["state"] == "accepted"), None)
        work_state = work["state"] if work else "observed"
        if work_state == "verified" and obs > work["observation"]:
            work_state = "reopened"
        acceptance_state = "none"
        if acceptance:
            if instants.parse(acceptance["until"]) <= instant:
                acceptance_state = "expired"
            elif acceptance["source"] != obs:
                acceptance_state = "review_required"
            else:
                acceptance_state = "active"
        due = work.get("due") if work else None
        findings.append({"finding": identifier, "state": state, "last_observed": obs,
                         "present": obs == current, "verification_supported": ready,
                         "detail": item, "decision": decision, "history": events, "occurrences": count,
                         "work_state": work_state, "work": work, "acceptance": acceptance,
                         "acceptance_state": acceptance_state, "overdue": bool(due and instants.parse(due) <= instant),
                         "revision": evidence.digest([site, asset, current, obs, identifier, events])})
    host = latest["hosts"][0] if latest else {}
    return {"site": site, "id": assets.label(asset), "criticality": level,
            "observation": current, "score": host.get("score_explanation"),
            "coverage": host.get("coverage"), "findings": findings}


def execute(args):
    with assets.registry(args.site) as db:
        asset = assets.lookup(db, args.site, args.id)["id"]
        result = register(db, args.site, asset)
        if args.action == "risks":
            return result
        if not (args.note or "").strip() or not result["observation"]:
            raise ValueError("A linked asset and --note are required.")
        if args.action == "criticality":
            if args.level not in LEVELS:
                raise ValueError("Specify a criticality --level.")
            assets.record(db, args.site, asset, result["observation"], "criticality",
                          level=args.level, note=args.note)
        elif args.action == "disposition":
            if args.observation != result["observation"]:
                raise StaleRemediation("Use the current register --observation. Refresh assets risks.")
            finding = next((r for r in result["findings"] if r["finding"] == args.finding), None)
            revision = getattr(args, "remediation_revision", None)
            if revision is not None and (not finding or revision != finding["revision"]):
                raise StaleRemediation("Remediation changed. Refresh before saving.")
            if not finding or args.state not in STATES or not (args.owner or "").strip():
                raise ValueError("Specify a current --finding, --state and --owner.")
            if args.state == "verified" and not finding["verification_supported"]:
                raise ValueError("Comparable assessment evidence is required for verification.")
            if revision is not None and finding["occurrences"] != 1:
                raise ValueError("Ambiguous finding. Review the individual snapshot occurrences.")
            due = getattr(args, "due", None)
            if due:
                if args.state not in SCHEDULED:
                    raise ValueError("A due date requires planned, controlled or pending work.")
                instants.parse(due)
            if args.state == "accepted":
                if instants.parse(args.until) <= instants.parse(now()):
                    raise ValueError("Acceptance must expire in the future.")
            elif args.until:
                raise ValueError("Use --until only for acceptance.")
            assets.record(db, args.site, asset, args.observation, "disposition",
                          source=finding["last_observed"], finding=args.finding, state=args.state,
                          owner=args.owner, until=args.until, note=args.note, **({"due": due} if due else {}))
        else:
            raise ValueError("Unknown remediation action.")
        return register(db, args.site, asset)
