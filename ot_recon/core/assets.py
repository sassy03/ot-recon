"""Site-local identity ledger for explicitly imported saved inventories."""
import hashlib
import ipaddress
import json
import re
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timezone

from ot_recon.core import history, runner
from ot_recon.core.identity import FIELDS
from ot_recon.core.paths import OUTPUT_DIR

DATABASE = OUTPUT_DIR / "assets.sqlite3"
_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY, site TEXT NOT NULL, source TEXT NOT NULL,
    run_key TEXT NOT NULL, digest TEXT NOT NULL, stamp TEXT, mode TEXT,
    UNIQUE(site, run_key));
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY, site TEXT NOT NULL, retired INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS observations (
    id INTEGER PRIMARY KEY, run INTEGER NOT NULL REFERENCES runs(id),
    ip TEXT NOT NULL, evidence TEXT NOT NULL, asset INTEGER REFERENCES assets(id),
    reason TEXT NOT NULL, candidates TEXT NOT NULL,
    UNIQUE(run, ip), UNIQUE(run, asset));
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
        fields = (*FIELDS, "identity_evidence", "identity_conflicts", "first_seen", "last_seen")
        rows[ip] = {key: host[key] for key in fields if key in host}
    return rows


def register(db, site, path, snapshot):
    """A migrated copy of the same run is a replay. Reject reused IDs with changed data."""
    digest = hashlib.sha256(dump(snapshot).encode()).hexdigest()
    key = "id:" + snapshot["snapshot_id"] if snapshot["snapshot_id"] else "sha256:" + digest
    prior = db.execute("SELECT id,digest FROM runs WHERE site=? AND run_key=?", (site, key)).fetchone()
    if prior:
        if prior["digest"] != digest:
            raise ValueError("Snapshot ID already registered with different content.")
        return prior["id"], False
    scan = snapshot.get("scan") or {}
    stamp = snapshot.get("timestamp") or scan.get("finished")
    run = db.execute("""INSERT INTO runs(site,source,run_key,digest,stamp,mode)
                        VALUES(?,?,?,?,?,?)""",
                     (site, path.name, key, digest, stamp, scan.get("mode"))).lastrowid
    return run, True
