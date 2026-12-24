"""Authenticated review and remediation views. All writes remain explicit jobs."""
from contextlib import closing, contextmanager
from datetime import timedelta
import json
import sqlite3

from flask import Blueprint, jsonify, request

from ot_recon.core import assets, history, instants, remediation, reviews
from ot_recon.webapp.dashboard import _files

governance = Blueprint("governance", __name__, url_prefix="/api/governance")


@governance.after_request
def private(response):
    response.headers["Cache-Control"] = "private, no-store"
    return response


@contextmanager
def _reader(path):
    with closing(sqlite3.connect(path.absolute().as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        yield db


@governance.get("/reviews")
def review_queue():
    name = request.args.get("name")
    snapshot = request.args.get("snapshot")
    if snapshot is not None and not name:
        return jsonify(error="Select an approved baseline."), 400
    try:
        if not reviews.DATABASE.exists():
            return jsonify(baselines=[]) if name is None else (jsonify(error="Baseline unavailable."), 404)
        latest = None
        if snapshot is not None:
            path = next((p for p in _files(history.HISTORY_DIR, ".json") if p.name == snapshot), None)
            if not path or path.stat().st_nlink != 1:
                return jsonify(error="Snapshot unavailable. Refresh the dashboard."), 404
            latest = history.load_current_snapshot(path)
        with _reader(reviews.DATABASE) as db:
            if name is not None and not db.execute("SELECT 1 FROM baselines WHERE name=?", (name,)).fetchone():
                return jsonify(error="Baseline unavailable."), 404
            return jsonify(reviews.overview(db, name, latest))
    except (ValueError, KeyError, TypeError, IndexError, RecursionError):
        return jsonify(error="Cannot review this baseline or snapshot. Check revocation and integrity."), 422
    except (sqlite3.Error, OSError):
        return jsonify(error="Review data unavailable. Refresh and retry."), 503


def _portfolio(db, site):
    stamp = remediation.now()
    instant, nanos = instants.parse(stamp)
    horizon = (instant + timedelta(days=30), nanos)
    findings = []
    unassessed = []
    for asset, retired in db.execute("SELECT id,retired FROM assets WHERE site=? ORDER BY id", (site,)):
        register = remediation.register(db, site, asset, as_of=stamp)
        current = register["observation"]
        if current is None:
            continue
        if not db.execute("SELECT 1 FROM assessments WHERE observation=?", (current,)).fetchone():
            unassessed.append(register["id"])
        for finding in register["findings"]:
            decision = finding["decision"] or {}
            until = decision.get("until")
            findings.append(dict(finding, asset=register["id"], observation=current,
                                 retired=bool(retired), criticality=register["criticality"],
                                 owner=decision.get("owner"), until=until,
                                 expiring=finding["state"] == "accepted" and instants.parse(until) <= horizon))
    journal = [dict(row, asset=assets.label(row["asset"]), detail=json.loads(row["detail"]))
               for row in db.execute("""SELECT asset,observation,recorded,operator,kind,detail FROM journal
                    WHERE site=? AND kind IN ('criticality','disposition') ORDER BY id DESC""", (site,))]
    return dict(site=site, as_of=stamp, horizon=instants.iso(horizon), findings=findings,
                unassessed=unassessed, journal=journal)


@governance.get("/remediation")
def portfolio():
    site = request.args.get("site")
    if not site:
        return jsonify(error="Select a registry site."), 400
    try:
        with _reader(assets.DATABASE) as db:
            if not db.execute("SELECT 1 FROM runs WHERE site=? LIMIT 1", (site,)).fetchone():
                return jsonify(error="Site unavailable."), 404
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='assessments'").fetchone():
                return jsonify(error="Legacy registry has no assessment records."), 422
            return jsonify(_portfolio(db, site))
    except (ValueError, KeyError, TypeError, IndexError, RecursionError, sqlite3.Error, OSError):
        return jsonify(error="Remediation data unavailable. Check the registry and refresh."), 503
