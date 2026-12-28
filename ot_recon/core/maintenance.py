"""Offline storage health, SQLite backups and non-destructive restore verification."""

from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import shutil
import sqlite3
from tempfile import TemporaryDirectory
from uuid import uuid4

from . import evidence, storage


OPERATIONS = ("status", "recover", "backup", "verify")
DATABASES = ("assets.sqlite3", "dispositions.sqlite3", "reviews.sqlite3", "site-configs.sqlite3",
             "jobs.sqlite3", ".artifacts.sqlite3")


def _databases(root):
    for name in DATABASES:
        path = root / name
        if path.exists() or path.is_symlink():
            yield path
    sites = root / "sites"
    if sites.exists():
        if not storage._plain(sites, True):
            raise ValueError("Unsafe site registry directory.")
        for directory in sorted(sites.iterdir()):
            if re.fullmatch("[a-f0-9]{64}", directory.name):
                if not storage._plain(directory, True):
                    raise ValueError("Unsafe site directory.")
                path = directory / "reviews.sqlite3"
                if path.exists() or path.is_symlink():
                    yield path


def _copy(source, target, job):
    if not storage._plain(source):
        raise ValueError(f"Unsafe database file: {source.name}")
    job.check_cancelled()

    def progress(status, remaining, total):
        job.check_cancelled()
        if status in (5, 6):
            # SQLITE_BUSY / SQLITE_LOCKED names are unavailable on Python 3.10.
            raise ValueError("Database is busy. Retry after other writes finish.")

    with closing(sqlite3.connect(source.absolute().as_uri() + "?mode=ro", uri=True, timeout=2)) as src, \
            closing(sqlite3.connect(target)) as dst:
        src.backup(dst, pages=128, progress=progress)
        dst.execute("PRAGMA trusted_schema=OFF")
        if dst.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise ValueError(f"Database integrity check failed: {source.name}")


def _backup(root, directory, job):
    paths = list(_databases(root))
    if not paths:
        raise ValueError("No assessment databases to back up.")
    identifier = uuid4().hex
    manifest = dict(version=1, created=datetime.now(timezone.utc).isoformat(), databases={})
    directory.mkdir(mode=0o700, exist_ok=True)
    if not storage._plain(directory, True):
        raise ValueError("Unsafe backup directory.")
    # Keep a partial set outside the published ID namespace until all checks succeed.
    with TemporaryDirectory(dir=directory, prefix=".building-") as temp:
        for i, source in enumerate(paths):
            job.progress("backup", i, len(paths), source.name)
            key = source.relative_to(root).as_posix()
            target = Path(temp) / source.relative_to(root)
            target.parent.mkdir(parents=True, exist_ok=True)
            _copy(source, target, job)
            manifest["databases"][key] = evidence.fingerprint(target, job.check_cancelled)
        file = Path(temp) / "manifest.json"
        file.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        job.check_cancelled()
        Path(temp).rename(directory / identifier)
    job.progress("backup", len(paths), len(paths))
    return dict(backup_id=identifier, **manifest)


def _verify(directory, identifier, job):
    if not re.fullmatch("[a-f0-9]{32}", identifier or ""):
        raise ValueError("Supply an existing --backup-id.")
    folder = directory / identifier
    file = folder / "manifest.json"
    if not (storage._plain(directory, True) and storage._plain(folder, True) and storage._plain(file)):
        raise ValueError("Backup unavailable.")
    manifest = json.loads(file.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or manifest.get("version") != 1:
        raise ValueError("Unsupported backup manifest.")
    records = manifest.get("databases")
    # Enumerate known paths locally. Never open arbitrary names from a manifest.
    paths = {p.relative_to(folder).as_posix(): p for p in _databases(folder)}
    if not paths or not isinstance(records, dict) or records.keys() != paths.keys():
        raise ValueError("Backup database set does not match the manifest.")
    with TemporaryDirectory(dir=directory, prefix=".restore-check-") as temp:
        for i, (name, source) in enumerate(paths.items()):
            job.progress("verify", i, len(paths), name)
            if not storage._plain(source) or evidence.fingerprint(source, job.check_cancelled) != records[name]:
                raise ValueError(f"Backup digest mismatch: {name}")
            _copy(source, Path(temp) / f"{i}.sqlite3", job)
    job.progress("verify", len(paths), len(paths))
    return dict(backup_id=identifier, verified=True, databases=records)


def execute(root, args, job):
    directory = root / "backups"
    operation = args.operation
    if operation != "verify" and args.backup_id:
        raise ValueError("Use --backup-id with --operation verify.")
    if operation == "backup":
        result = _backup(root, directory, job)
    elif operation == "verify":
        result = _verify(directory, args.backup_id, job)
    else:
        backups = sorted(p.name for p in directory.iterdir() if re.fullmatch("[a-f0-9]{32}", p.name)
                         and storage._plain(p, True)) if storage._plain(directory, True) else []
        sessions = storage.pending(root, recover=operation == "recover", check=job.check_cancelled)
        result = dict(backups=backups, sessions=sessions,
                      databases=[p.relative_to(root).as_posix() for p in _databases(root)])
    usage = shutil.disk_usage(root)
    return dict(operation=operation, root=str(root.absolute()), free_bytes=usage.free, total_bytes=usage.total,
                **result)
