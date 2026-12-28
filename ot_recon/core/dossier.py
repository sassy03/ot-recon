"""Project one currently linked asset without changing its registry or source files."""

from contextlib import closing
import ipaddress
import json
import sqlite3

from . import assets, evidence, findings, fleet, remediation, reviews


def update_profile(args):
    owner = (args.owner or "").strip()
    reference = (args.reference or "").strip()
    note = (args.note or "").strip()
    if not note or not (owner or reference):
        raise ValueError("Supply --note and an asset --owner or --reference.")
    if len(owner) > 200 or max(len(reference), len(note)) > 2000:
        raise ValueError("Limit owner to 200 characters and reference and note to 2000 each.")
    with assets.registry(args.site) as db:
        asset = assets.lookup(db, args.site, args.id)
        current = db.execute("SELECT max(id) FROM observations WHERE asset=?", (asset["id"],)).fetchone()[0]
        if not current or current != args.observation:
            raise ValueError("Refresh Asset 360 and supply its current --observation.")
        assets.record(db, args.site, asset["id"], current, "profile", owner=owner,
                      reference=reference, note=note)
    return {"site": args.site, "id": args.id, "observation": current, "action": "profile"}


def _baselines(site, timeline, warnings):
    database = fleet.review_database(site)
    if not database.exists():
        return []
    by_digest = {row["digest"]: row for row in timeline}
    result = []
    try:
        with closing(sqlite3.connect(database.absolute().as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
            db.execute("BEGIN")
            for name, digest in db.execute("SELECT name,digest FROM baselines ORDER BY name"):
                if digest not in by_digest:
                    continue
                state = reviews._state(db, name)
                raw, = db.execute("SELECT snapshot FROM baselines WHERE name=?", (name,)).fetchone()
                if state["approval"]["digest"] != digest or evidence.digest(json.loads(raw)) != digest:
                    raise ValueError
                row = by_digest[digest]
                result.append(dict(name=name, observation=row["observation"], run=row["run"],
                                   status="revoked" if state["revoked"] else "approved",
                                   at=state["approval"]["at"], digest=digest))
    except (sqlite3.Error, ValueError, TypeError, KeyError, RecursionError):
        warnings.add("Site baseline records could not be verified.")
        return []
    return result


def _address(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _archived_context(snapshot, row):
    scan = snapshot.get("scan") or {}
    host, = [h for h in snapshot["hosts"] if _address(h.get("ip")) == row["ip"]]
    basis = {"passive": "Captured traffic", "active": "Reachability"}.get(row["mode"], "Unknown")
    paths = []
    for record in [scan.get("segmentation_findings") or [], *(h.get("risks") or [] for h in snapshot["hosts"])]:
        for item in record:
            subject = item.get("subject")
            if item.get("rule_id") != "zone.conduit" or not isinstance(subject, list) or len(subject) != 4:
                continue
            src, dst, port, transport = subject
            if row["ip"] in (_address(src), _address(dst)):
                paths.append(dict(observation=row["observation"], basis=basis, source=src, destination=dst,
                                  port=port, transport=transport, evidence=item.get("evidence")))
    return dict(coverage=host.get("coverage"), zone=host.get("zone"), device_type=host.get("type"),
                finished=scan.get("finished"), communication=paths)


def _related(db, site, identifier):
    """Keep original replacement candidates separate from linked asset evidence."""
    rows = db.execute("""SELECT o.id,o.asset,o.ip,o.reason,o.candidates,r.stamp FROM observations o
                         JOIN runs r ON r.id=o.run WHERE r.site=?
                         AND o.reason IN ('possible_replacement','possible_reassignment') ORDER BY o.id""",
                      (site,))
    for row in rows:
        candidates = json.loads(row["candidates"])
        linked = assets.label(row["asset"]) if row["asset"] else None
        if identifier in candidates or identifier == linked:
            yield dict(observation=row["id"], address=row["ip"], reason=row["reason"],
                       candidates=candidates, linked=linked, stamp=row["stamp"])


def project(db, site, asset):
    """Use the caller's read transaction, preserving registry import order."""
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    result = assets.asset_detail(db, site, asset, with_scores="assessments" in tables)
    warnings = set()
    timeline = result["timeline"]
    sources = {r["observation"]: r for r in timeline}
    profile = {"owner": None, "references": []}
    for entry in result["journal"]:
        if entry["kind"] == "profile":
            detail = entry["detail"]
            if detail.get("owner"):
                profile["owner"] = detail["owner"]
            ref = detail.get("reference")
            if ref and ref not in profile["references"]:
                profile["references"].append(ref)
    register = None
    if "assessments" in tables:
        register = remediation.register(db, site, asset["id"])
        register["findings"] = list(findings.asset_rows(register, sources, bool(asset["retired"])))
        findings.connect_reviews(register["findings"], sources, warnings)
        for obs, raw in db.execute("""SELECT o.id,a.evidence FROM observations o JOIN assessments a
                                      ON o.id=a.observation WHERE o.asset=?""", (asset["id"],)):
            sources[obs]["coverage"] = json.loads(raw)["hosts"][0].get("coverage")
    else:
        warnings.add("Assessment register unavailable. Reconcile original snapshots to backfill evidence.")
    for row in timeline:
        try:
            if "archives" not in tables:
                raise ValueError
            _, snapshot = fleet.load(db, site, row["run"])
            row.update(_archived_context(snapshot, row))
        except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
            warnings.add(f'Observation #{row["observation"]} has no usable verified archive. '
                         'Only registry evidence is shown.')
    result.update(profile=profile, register=register, latest=timeline[-1] if timeline else None,
                  related=list(_related(db, site, result["id"])),
                  baselines=_baselines(site, timeline, warnings), warnings=sorted(warnings))
    return result


def read(site, identifier):
    if not assets.DATABASE.exists() or assets.DATABASE.is_symlink():
        raise ValueError("Registry unavailable.")
    with closing(sqlite3.connect(assets.DATABASE.absolute().as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        return project(db, site, assets.lookup(db, site, identifier))
