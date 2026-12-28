"""Local report index. Files define membership, the database never grants path access."""
from contextlib import contextmanager, closing
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import stat
from zipfile import BadZipFile

from . import evidence, history


class Conflict(ValueError):
    pass


def _plain(info):
    return not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT


def _version(path):
    info = path.lstat()
    if not _plain(info) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise FileNotFoundError
    return f"{info.st_dev}-{info.st_ino}-{info.st_size}-{info.st_mtime_ns}-{info.st_ctime_ns}", info


def _directory(root):
    info = root.lstat()
    return stat.S_ISDIR(info.st_mode) and _plain(info)


def files(root):
    if not root.exists() or not _directory(root):
        return
    for path in root.iterdir():
        if (path.name.startswith(".") or path.name.lower() == "cve_cache.json"
                or path.suffix.lower() not in {".html", ".pdf", ".json", ".csv", ".zip"}):
            continue
        try:
            version, info = _version(path)
        except OSError:
            continue
        yield path, version, info


@contextmanager
def _index(root, write=False):
    db = root / ".artifacts.sqlite3"
    if not _directory(root):
        raise FileNotFoundError
    if db.exists() or db.is_symlink():
        _version(db)
    with closing(sqlite3.connect(db, timeout=2)) as conn, conn:
        conn.execute("CREATE TABLE IF NOT EXISTS artifacts (name TEXT PRIMARY KEY, metadata TEXT)")
        if write:
            conn.execute("BEGIN IMMEDIATE")
        yield conn


def _save(conn, name, record):
    conn.execute("INSERT OR REPLACE INTO artifacts VALUES (?,?)", (name, json.dumps(record)))


def _stamp():
    return datetime.now(timezone.utc).isoformat()


def _source(path):
    if path and path.parent.absolute() == history.HISTORY_DIR.absolute() and path.suffix == ".json":
        try:
            if _directory(path.parent):
                return {"snapshot": path.name, "source_version": _version(path)[0]}
        except OSError:
            pass
    return {"snapshot": path.name if path else None}


def record(root, result, args):
    outputs = result.artifacts
    data = result.data if isinstance(result.data, dict) else {}
    scan = data.get("scan") or {}
    site = scan.get("site_configuration") or {}
    source = next((a["path"] for a in outputs if a["kind"] == "snapshot"), None)
    topology = result.command == "history" and getattr(args, "topology", None)
    if result.command in {"report", "evidence"} or topology:
        source = data.get("snapshot") or getattr(args, "snapshot", None)
    targets = {Path(a["path"]).absolute() for a in outputs if a["kind"] != "snapshot"}
    for path, version, _ in files(root):
        if path.absolute() not in targets:
            continue
        digest = data.get("sha256") if result.command == "evidence" else None
        record = dict(command=result.command, site=site.get("site") or getattr(args, "site", None),
                      revision=site.get("revision"), target=scan.get("target"),
                      generated=_stamp(), version=version, status="recorded",
                      sha256=digest or evidence.fingerprint(path)["sha256"],
                      **_source(Path(source) if source else None))
        with _index(root, True) as conn:
            if version != _version(path)[0]:
                raise Conflict("Output changed while indexing.")
            _save(conn, path.name, record)


def listing(root):
    records = {}
    if (root / ".artifacts.sqlite3").exists():
        with _index(root) as conn:
            records = {k: json.loads(v) for k, v in conn.execute("SELECT name, metadata FROM artifacts")}
    rows = []
    for path, version, info in files(root):
        meta = records.get(path.name, {})
        source = meta.pop("source_version", None)
        if source and Path(meta["snapshot"]).name == meta["snapshot"]:
            snap = history.HISTORY_DIR / meta["snapshot"]
            if _source(snap).get("source_version") == source:
                meta["source_path"] = str(snap)
        if meta.get("version", version) != version:
            meta.update(status="changed")
        rows.append({"status": "unchecked", "archived": False, **meta,
                     "name": path.name, "format": path.suffix[1:].lower(), "bytes": info.st_size,
                     "modified": datetime.fromtimestamp(info.st_mtime, timezone.utc).isoformat(),
                     "version": version})
    return sorted(rows, key=lambda r: r["modified"], reverse=True)


def _check(path, meta, expected):
    invalid = False
    if path.suffix.lower() == ".zip":
        try:
            actual = evidence.verify(path)["sha256"]
        except (BadZipFile, NotImplementedError, ValueError, RecursionError, EOFError):
            invalid = True
            actual = evidence.fingerprint(path)["sha256"]
    else:
        actual = evidence.fingerprint(path)["sha256"]
    baseline = meta.get("sha256")
    if invalid:
        status = "invalid"
    elif any(d and d != actual for d in (expected, baseline)):
        status = "mismatch"
    else:
        status = "verified" if expected or baseline else "recorded"
        meta["sha256"] = actual
    meta.update(status=status, observed=actual, checked=_stamp(), expected=expected,
                manifest_valid=not invalid if path.suffix.lower() == ".zip" else None)


def update(root, path, version, action, expected=None, confirmation=None):
    # Do not hold the writer lock while reading potentially large evidence.
    with _index(root) as conn:
        before = conn.execute("SELECT metadata FROM artifacts WHERE name=?", (path.name,)).fetchone()
    meta = json.loads(before[0]) if before else {}
    if action == "verify":
        _check(path, meta, expected)
    elif action == "delete" and meta.get("status") == "verified":
        if evidence.fingerprint(path)["sha256"] != meta.get("sha256"):
            raise Conflict("Content changed. Verify again before deletion.")
    with _index(root, True) as conn:
        current = conn.execute("SELECT metadata FROM artifacts WHERE name=?", (path.name,)).fetchone()
        if current != before or version != _version(path)[0]:
            raise Conflict("Artifact changed. Refresh and try again.")
        if action == "delete":
            if (confirmation != path.name or not meta.get("archived") or not meta.get("generated")
                    or meta.get("version") != version or meta.get("status") != "verified"):
                raise Conflict("Only archived, verified job outputs with exact confirmation can be deleted.")
            path.unlink()
            conn.execute("DELETE FROM artifacts WHERE name=?", (path.name,))
            return {"status": "deleted"}
        if action == "verify":
            meta["version"] = version
        elif action in {"archive", "restore"}:
            meta["archived"] = action == "archive"
        else:
            raise ValueError("Unknown action.")
        _save(conn, path.name, meta)
        return meta
