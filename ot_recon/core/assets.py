"""Site-local identity ledger for explicitly imported saved inventories."""
import hashlib
import ipaddress
import json
import re
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timezone

from ot_recon.core import components, history, runner
from ot_recon.core.identity import FIELDS
from ot_recon.core.paths import OUTPUT_DIR

ACTIONS = ("list", "show", "timeline", "conflicts", "reconcile", "confirm", "separate",
           "unlink", "retire", "risks", "criticality", "disposition", "fleet", "runs",
           "import", "approve", "compare", "baselines", "revoke", "export", "dossier", "profile")
DATABASE = OUTPUT_DIR / "assets.sqlite3"
_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY, site TEXT NOT NULL, source TEXT NOT NULL,
    run_key TEXT NOT NULL, digest TEXT NOT NULL, stamp TEXT, mode TEXT,
    UNIQUE(site, run_key));
CREATE TABLE IF NOT EXISTS archives (
    run INTEGER PRIMARY KEY REFERENCES runs(id), payload BLOB NOT NULL, compressed INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY, site TEXT NOT NULL, retired INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS observations (
    id INTEGER PRIMARY KEY, run INTEGER NOT NULL REFERENCES runs(id),
    ip TEXT NOT NULL, evidence TEXT NOT NULL, asset INTEGER REFERENCES assets(id),
    reason TEXT NOT NULL, candidates TEXT NOT NULL,
    UNIQUE(run, ip), UNIQUE(run, asset));
CREATE TABLE IF NOT EXISTS assessments (
    observation INTEGER PRIMARY KEY REFERENCES observations(id), evidence TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS by_asset ON observations(asset, run);
CREATE TABLE IF NOT EXISTS journal (
    id INTEGER PRIMARY KEY, site TEXT NOT NULL, asset INTEGER REFERENCES assets(id),
    observation INTEGER REFERENCES observations(id), kind TEXT NOT NULL,
    detail TEXT NOT NULL, operator TEXT NOT NULL, recorded TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS by_site ON assets(site);
CREATE INDEX IF NOT EXISTS by_timeline ON journal(site, asset, id);
"""


def dump(value):
    return json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":"))


def label(number):
    return f"ASSET-{number:06d}"


@contextmanager
def registry(site):
    if not isinstance(site, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", site):
        raise ValueError("Invalid site name.")
    DATABASE.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(DATABASE)) as db, db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.executescript(_SCHEMA)
        db.execute("BEGIN IMMEDIATE")
        yield db


def record(db, site, asset, observation, kind, **detail):
    db.execute("""INSERT INTO journal(site,asset,observation,kind,detail,operator,recorded)
                  VALUES(?,?,?,?,?,?,?)""",
               (site, asset, observation, kind, dump(detail), runner.current_user(),
                datetime.now(timezone.utc).isoformat()))


def inventory(snapshot):
    rows = {}
    for host in snapshot["hosts"]:
        address = host.get("ip")
        if not isinstance(address, str):
            raise ValueError("Missing host IP.")
        ip = str(ipaddress.ip_address(address))
        if ip in rows:
            raise ValueError("Duplicate host IP in snapshot.")
        fields = (*FIELDS, "identity_evidence", "identity_conflicts", "protocol_evidence", "first_seen", "last_seen")
        rows[ip] = {key: host[key] for key in fields if key in host}
        inventory_data = components.inventory(host)
        if inventory_data:
            rows[ip]["component_inventory"] = inventory_data
    return rows


def register(db, site, path, snapshot):
    """A migrated copy of the same run is a replay. Reject reused IDs with changed data."""
    run, fresh, _ = _register(db, site, path, snapshot)
    return run, fresh


def _register(db, site, path, snapshot):
    """Return the exact envelope matching the registered digest for archive backfill."""
    digest = hashlib.sha256(dump(snapshot).encode()).hexdigest()
    key = "id:" + snapshot["snapshot_id"] if snapshot["snapshot_id"] else "sha256:" + digest
    prior = db.execute("SELECT id,digest FROM runs WHERE site=? AND run_key=?", (site, key)).fetchone()
    if (not prior and not snapshot["snapshot_id"]) or (prior and prior["digest"] != digest):
        # Before v3, ID-less imports used the digest of the v2 envelope as key.
        earlier = history.prior_identity(snapshot)
        if earlier is not snapshot:
            previous = hashlib.sha256(dump(earlier).encode()).hexdigest()
            if not prior and not snapshot["snapshot_id"]:
                prior = db.execute("SELECT id,digest FROM runs WHERE site=? AND run_key=?",
                                   (site, "sha256:" + previous)).fetchone()
            if prior and prior["digest"] == previous:
                return prior["id"], False, earlier
    if prior:
        if prior["digest"] != digest:
            raise ValueError("Snapshot ID already registered with different content.")
        return prior["id"], False, snapshot
    scan = snapshot.get("scan") or {}
    stamp = snapshot.get("timestamp") or scan.get("finished")
    run = db.execute("""INSERT INTO runs(site,source,run_key,digest,stamp,mode)
                        VALUES(?,?,?,?,?,?)""",
                     (site, path.name, key, digest, stamp, scan.get("mode"))).lastrowid
    return run, True, snapshot


def ingest(site, source, *, keep=None, check=None):
    path = history.find_snapshot(source)
    return ingest_snapshot(site, path, history.load_current_snapshot(path), keep, check)


def ingest_snapshot(site, path, snapshot, keep=None, check=None):
    from ot_recon.core import fleet, remediation
    from ot_recon.core.reconciliation import reconcile

    rows = inventory(snapshot)
    with registry(site) as db:
        run, fresh, archived = _register(db, site, path, snapshot)
        if fresh:
            previous = db.execute("""SELECT o.asset,o.ip,o.evidence FROM observations o
                JOIN runs r ON r.id=o.run WHERE r.site=? AND o.asset IS NOT NULL ORDER BY o.run""",
                                  (site,))
            prior = ((a, ip, json.loads(raw)) for a, ip, raw in previous)
            for ip, asset, reason, candidates in reconcile(prior, rows):
                if check:
                    check()
                if reason == "first_seen":
                    asset = db.execute("INSERT INTO assets(site) VALUES(?)", (site,)).lastrowid
                observation = db.execute("""INSERT INTO observations(run,ip,evidence,asset,reason,candidates)
                    VALUES(?,?,?,?,?,?)""", (run, ip, dump(rows[ip]), asset, reason,
                                              dump([label(a) for a in candidates]))).lastrowid
                if asset:
                    observe(db, site, asset, observation, reason)
                else:
                    record(db, site, None, observation, "pending", reason=reason)
        remediation.retain(db, run, snapshot)
        fleet.archive(db, site, run, archived, keep)
        if check:
            check()
        return {"site": site, "run": run, "replay": not fresh,
                "observations": observations(db, site, "o.run=?", run)}


def observations(db, site, condition, *params):
    sql = """SELECT o.id AS observation, o.asset, o.ip, o.reason, o.candidates, o.evidence,
                    r.id AS run, r.source, r.stamp, r.mode, r.digest
             FROM observations o JOIN runs r ON o.run=r.id WHERE r.site=? AND """
    rows = []
    for row in db.execute(sql + condition + " ORDER BY o.id", (site, *params)):
        item = dict(row)
        item["asset"] = label(item["asset"]) if item["asset"] else None
        for key in ("candidates", "evidence"):
            item[key] = json.loads(item[key])
        rows.append(item)
    return rows


def _retirement_cutoff(db, site, asset):
    row = db.execute("""SELECT detail FROM journal WHERE site=? AND asset=?
                        AND kind='retire' ORDER BY id DESC LIMIT 1""", (site, asset)).fetchone()
    return json.loads(row["detail"]).get("through_run") if row else None


def observe(db, site, asset, observation, reason):
    revived = False
    if db.execute("SELECT retired FROM assets WHERE id=?", (asset,)).fetchone()[0]:
        cutoff = _retirement_cutoff(db, site, asset)
        run = db.execute("SELECT run FROM observations WHERE id=?", (observation,)).fetchone()[0]
        if cutoff is None or run > cutoff:
            db.execute("UPDATE assets SET retired=0 WHERE id=?", (asset,))
            revived = True
    record(db, site, asset, observation, "reappeared" if revived else "observed", reason=reason)


def lookup(db, site, identifier):
    if not re.fullmatch(r"ASSET-[0-9]{6,18}", identifier or ""):
        raise ValueError("Supply an asset --id such as ASSET-000001.")
    asset = db.execute("SELECT * FROM assets WHERE site=? AND id=?",
                       (site, int(identifier[6:]))).fetchone()
    if not asset:
        raise ValueError("Unknown asset in this site.")
    return asset


def summary(asset, rows):
    last = rows[-1] if rows else None
    return {"id": label(asset["id"]), "status": "unlinked" if not rows else
            "retired" if asset["retired"] else "active",
            "observations": len(rows), "latest_ip": last["ip"] if last else None,
            "addresses": list(dict.fromkeys(row["ip"] for row in rows))}


def inspect(site, action, identifier=None):
    with registry(site) as db:
        result = {"site": site}
        if action == "conflicts":
            result["pending"] = observations(db, site, "o.asset IS NULL")
        elif action == "list":
            result["assets"] = []
            for asset in db.execute("SELECT * FROM assets WHERE site=? ORDER BY id", (site,)):
                rows = db.execute("SELECT ip FROM observations WHERE asset=? ORDER BY run",
                                  (asset["id"],)).fetchall()
                result["assets"].append(summary(asset, rows))
        elif action in ("show", "timeline"):
            return asset_detail(db, site, lookup(db, site, identifier), timeline=action == "timeline")
        else:
            raise ValueError("Unknown asset action.")
        return result


def asset_detail(db, site, asset, *, timeline=True, with_scores=True):
    """Project one registry row within the caller's transaction."""
    from ot_recon.core.lifecycle import transitions

    result = {"site": site}
    rows = observations(db, site, "o.asset=?", asset["id"])
    result.update(summary(asset, rows))
    result["latest"] = rows[-1] if rows else None
    if timeline:
        scores = {}
        query = """SELECT o.id, a.evidence FROM observations o
                   JOIN assessments a ON a.observation=o.id WHERE o.asset=?"""
        for obs, raw in db.execute(query, (asset["id"],)) if with_scores else ():
            host = json.loads(raw)["hosts"][0]
            model = (host.get("score_explanation") or {}).get("model", "unversioned")
            scores[obs] = {"score": host.get("risk_score"), "score_model": model}
        result["timeline"] = [dict(row, **scores.get(row["observation"], {"score": None}))
                              for row in transitions(rows)]
        result["journal"] = [
            dict(row, detail=json.loads(row["detail"])) for row in db.execute(
                """SELECT id,observation,kind,detail,operator,recorded FROM journal
                   WHERE site=? AND asset=? ORDER BY id""", (site, asset["id"]))]
    return result


def decide(site, action, identifier=None, observation=None, note=None):
    """Decide only pending links. Undo requires the currently linked asset."""
    if not (note or "").strip():
        raise ValueError("An operator --note is required.")
    with registry(site) as db:
        if action == "separate":
            if identifier:
                raise ValueError("Separate creates a new asset. Omit --id.")
            asset = db.execute("INSERT INTO assets(site) VALUES(?)", (site,)).lastrowid
        else:
            asset = lookup(db, site, identifier)["id"]
        if action == "retire":
            if observation is not None:
                raise ValueError("Retirement applies to an asset. Omit --observation.")
            updated = db.execute("""UPDATE assets SET retired=1 WHERE id=? AND retired=0
                                  AND EXISTS (SELECT 1 FROM observations WHERE asset=?)""",
                                 (asset, asset)).rowcount
            if not updated:
                raise ValueError("Only active assets may be retired.")
        else:
            row = db.execute("""SELECT o.* FROM observations o JOIN runs r ON r.id=o.run
                                WHERE r.site=? AND o.id=?""", (site, observation)).fetchone()
            if not row:
                raise ValueError("Unknown --observation in this site.")
            if action == "unlink":
                if row["asset"] != asset:
                    raise ValueError("Observation is not linked to this asset.")
                target = None
            elif action in ("confirm", "separate"):
                if row["asset"] is not None:
                    raise ValueError("Observation already linked. Unlink it first.")
                if db.execute("SELECT 1 FROM observations WHERE run=? AND asset=?",
                              (row["run"], asset)).fetchone():
                    raise ValueError("Asset already linked within this snapshot.")
                target = asset
            else:
                raise ValueError("Unknown decision.")
            db.execute("UPDATE observations SET asset=? WHERE id=?", (target, observation))
        detail = {"note": note.strip()}
        if action == "retire":
            detail["through_run"] = db.execute("SELECT max(id) FROM runs WHERE site=?", (site,)).fetchone()[0]
        elif action == "unlink":
            cutoff = _retirement_cutoff(db, site, asset)
            if cutoff is not None:
                db.execute("""UPDATE assets SET retired=1 WHERE id=? AND NOT EXISTS
                              (SELECT 1 FROM observations WHERE asset=? AND run>?)""",
                           (asset, asset, cutoff))
        record(db, site, asset, observation, action, **detail)
        if action in ("confirm", "separate"):
            observe(db, site, asset, observation, "operator")
        return {"site": site, "action": action, "id": label(asset), "observation": observation}
