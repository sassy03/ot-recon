"""Browse retained identities without creating or upgrading a registry."""
from contextlib import closing
import json
import sqlite3

from flask import Blueprint, jsonify, request

from ot_recon.core import assets, dossier, fleet, remediation

registry = Blueprint("registry", __name__, url_prefix="/api/registry")


def _inventory(db, site):
    # Read only the latest evidence per asset. Earlier evidence stays on the detail page.
    rows = db.execute("""
        WITH totals AS (
            SELECT a.id, a.retired, count(o.id) AS total, max(o.id) AS latest
            FROM assets a LEFT JOIN observations o ON o.asset=a.id
            WHERE a.site=? GROUP BY a.id
        )
        SELECT totals.*, o.ip, o.evidence FROM totals
        LEFT JOIN observations o ON o.id=totals.latest ORDER BY totals.id""", (site,))
    items = []
    for row in rows:
        item = {"id": assets.label(row["id"]), "observations": row["total"],
                "status": "retired" if row["retired"] else "active"}
        if row["latest"] is None:
            item["status"] = "unlinked"
        else:
            evidence = json.loads(row["evidence"])
            item.update(latest_ip=row["ip"], **{k: evidence.get(k) for k in assets.FIELDS})
            item["protocols"] = sorted(evidence.get("protocol_evidence") or {})
        items.append(item)
    pending = assets.observations(db, site, "o.asset IS NULL")
    # Original matching reasons remain after an operator links a disputed observation.
    candidates = assets.observations(db, site, """o.asset IS NOT NULL AND
        (o.reason NOT IN ('first_seen','vendor_serial_ip','insufficient_identity')
         OR instr(o.evidence, '"identity_conflicts"') > 0)""")
    conflicts = [r for r in pending + candidates if r["evidence"].get("identity_conflicts")
                 or r["reason"] not in ("first_seen", "vendor_serial_ip", "insufficient_identity")]
    return dict(site=site, assets=items, pending=pending, conflicts=conflicts)


def _read(db, site, identifier):
    db.row_factory = sqlite3.Row
    db.execute("BEGIN")
    if site is None:
        return jsonify(fleet.summary(db))
    if not db.execute("SELECT 1 FROM runs WHERE site=? LIMIT 1", (site,)).fetchone():
        return jsonify(error="Site unavailable."), 404
    if identifier is None:
        return jsonify(_inventory(db, site))
    try:
        asset = assets.lookup(db, site, identifier)
    except ValueError:
        return jsonify(error="Asset unavailable in this site."), 404
    if request.args.get("view") == "360":
        return jsonify(dossier.project(db, site, asset))
    scores = bool(db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='assessments'").fetchone())
    result = assets.asset_detail(db, site, asset, with_scores=scores)
    result["register"] = remediation.register(db, site, asset["id"]) if scores else None
    return jsonify(result)


@registry.get("")
def browse():
    site = request.args.get("site")
    identifier = request.args.get("id")
    if identifier is not None and site is None:
        return jsonify(error="Select a site first."), 400
    try:
        if not assets.DATABASE.exists():
            return jsonify(sites=[]) if site is None else (jsonify(error="Site unavailable."), 404)
        uri = assets.DATABASE.absolute().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=2)) as db:
            return _read(db, site, identifier)
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError, IndexError):
        return jsonify(error="Registry unavailable. Check the local database and refresh."), 503
