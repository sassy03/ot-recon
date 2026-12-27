"""Atomic, versioned storage of original YAML text under the output root."""

from contextlib import closing, contextmanager
from datetime import datetime, timezone
import re
import sqlite3

from ot_recon.core import config_schema, runner


class Conflict(ValueError):
    pass


@contextmanager
def _connect(root, write=False):
    path = root / "site-configs.sqlite3"
    if path.is_symlink():
        raise ValueError("The managed store cannot be a symbolic link.")
    root.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as db, db:
        db.row_factory = sqlite3.Row
        db.executescript("""
            CREATE TABLE IF NOT EXISTS sites (
                id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE);
            CREATE TABLE IF NOT EXISTS revisions (
                id INTEGER PRIMARY KEY, site INTEGER NOT NULL REFERENCES sites(id),
                name TEXT NOT NULL, yaml TEXT NOT NULL, operator TEXT NOT NULL,
                stamp TEXT NOT NULL, reason TEXT NOT NULL, restored INTEGER);
            CREATE INDEX IF NOT EXISTS site_history ON revisions(site, id);
        """)
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        yield db


def sites(root):
    with _connect(root) as db:
        return [dict(r) for r in db.execute("""
            SELECT s.id, s.name, max(r.id) AS revision FROM sites s
            JOIN revisions r ON r.site=s.id GROUP BY s.id ORDER BY s.name
        """)]


def _get(db, site, revision=None):
    if any(type(n) is not int or not 0 < n < 2**63 for n in ([site] if revision is None else [site, revision])):
        raise ValueError("Invalid site or revision.")
    row = db.execute("""SELECT * FROM revisions WHERE site=? AND (? IS NULL OR id=?)
                        ORDER BY id DESC LIMIT 1""", (site, revision, revision)).fetchone()
    if not row:
        raise ValueError("Unknown site or revision.")
    return row


def read(root, site, revision=None):
    with _connect(root) as db:
        row = _get(db, site, revision)
        history = db.execute("""SELECT id, name, operator, stamp, reason, restored FROM revisions
                                WHERE site=? ORDER BY id DESC""", (site,))
        return {"site": site, "revision": row["id"], "name": row["name"], "yaml": row["yaml"],
                "history": [dict(r) for r in history]}


def save(root, *, name, reason, text=None, site=None, expected=None, restore=None):
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_. -]{0,63}", name.strip()):
        raise ValueError("Use a site name of 1-64 letters, digits, spaces, dots, underscores or hyphens.")
    if not isinstance(reason, str) or not 1 <= len(reason.strip()) <= 500:
        raise ValueError("Enter a change reason of up to 500 characters.")
    name = name.strip()
    try:
        with _connect(root, write=True) as db:
            if site is None:
                if expected is not None or restore is not None:
                    raise ValueError("New sites cannot refer to an existing revision.")
                site = db.execute("INSERT INTO sites(name) VALUES (?)", (name,)).lastrowid
            else:
                if type(expected) is not int or _get(db, site)["id"] != expected:
                    raise Conflict("A newer revision exists. Reload before saving.")
                if restore is not None:
                    text = _get(db, site, restore)["yaml"]
                db.execute("UPDATE sites SET name=? WHERE id=?", (name, site))
            config_schema.resolve(text)
            revision = db.execute("""INSERT INTO revisions(site,name,yaml,operator,stamp,reason,restored)
                VALUES (?,?,?,?,?,?,?)""", (site, name, text, runner.current_user(),
                                           datetime.now(timezone.utc).isoformat(), reason.strip(), restore)).lastrowid
    except sqlite3.IntegrityError:
        raise Conflict("That site name is already in use.") from None
    return read(root, site, revision)


def pin(root, selection):
    if not isinstance(selection, dict) or set(selection) != {"site", "revision"}:
        raise ValueError("Select a managed site and revision.")
    with _connect(root) as db:
        row = _get(db, selection["site"])
        if type(selection["revision"]) is not int or selection["revision"] != row["id"]:
            raise Conflict("The selected configuration changed. Refresh and reselect the site.")
        cfg, view = config_schema.resolve(row["yaml"])
        if view["overrides"].get("output", {}).get("outfile"):
            cfg["output"]["outfile"] = str(root / cfg["output"]["outfile"])
        return cfg, {"site": row["site"], "name": row["name"], "revision": row["id"]}
