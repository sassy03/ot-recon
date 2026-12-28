"""Site-scoped archive, offline bundle import and independent baseline namespaces."""
import json
import zlib
from pathlib import Path
from types import SimpleNamespace

from ot_recon.core import assets, evidence, reviews

ACTIONS = ("fleet", "runs", "import", "approve", "compare", "baselines", "revoke")


def archive(db, site, run, snapshot, keep):
    db.execute("INSERT OR IGNORE INTO archives(run,payload) VALUES(?,?)",
               (run, assets.dump(snapshot).encode()))
    if keep is None:
        return
    if keep < 0:
        raise ValueError("Use a nonnegative archive --keep value.")
    old = db.execute("""SELECT run FROM archives JOIN runs r ON r.id=run
                        WHERE r.site=? AND compressed=0 ORDER BY run DESC LIMIT -1 OFFSET ?""",
                     (site, keep)).fetchall()
    for (number,) in old:
        data, = db.execute("SELECT payload FROM archives WHERE run=?", (number,)).fetchone()
        db.execute("UPDATE archives SET payload=?,compressed=1 WHERE run=?",
                   (zlib.compress(data), number))


def load(db, site, run):
    row = db.execute("""SELECT source,digest,payload,compressed FROM runs r
                        JOIN archives ON run=r.id WHERE site=? AND r.id=?""", (site, run)).fetchone()
    if not row:
        raise ValueError("No archived --run in this site. Replay the source if needed.")
    source, digest, data, compressed = row
    try:
        snapshot = json.loads(zlib.decompress(data) if compressed else data)
    except zlib.error as exc:
        raise ValueError("Damaged archive.") from exc
    if evidence.digest(snapshot) != digest:
        raise ValueError("Archived snapshot integrity check failed.")
    return Path(source), snapshot


def summary(db):
    sites = []
    for (site,) in db.execute("SELECT DISTINCT site FROM runs ORDER BY site"):
        counts = db.execute("""SELECT count(DISTINCT r.id), count(DISTINCT o.asset),
            count(DISTINCT CASE WHEN a.retired THEN o.asset END),
            count(CASE WHEN o.id IS NOT NULL AND o.asset IS NULL THEN 1 END)
            FROM runs r LEFT JOIN observations o ON o.run=r.id
            LEFT JOIN assets a ON o.asset=a.id WHERE r.site=?""", (site,)).fetchone()
        runs, total, retired, pending = counts
        sites.append(dict(site=site, runs=runs, active=total-retired, retired=retired, pending=pending))
    return {"sites": sites}


def review_database(site):
    return assets.DATABASE.parent / "sites" / evidence.digest(site) / "reviews.sqlite3"


def execute(args, check):
    site = args.site
    action = args.action
    if action == "import":
        if not args.bundle or not args.sha256:
            raise ValueError("Supply --bundle and its independently recorded --sha256.")
        verified = evidence.verify(args.bundle, args.sha256, check, include_snapshot=True)
        check()
        return assets.ingest_snapshot(site, Path(args.bundle), verified["snapshot"], args.keep, check)
    with assets.registry(site) as db:
        if action == "fleet":
            return summary(db)
        if action == "runs":
            rows = db.execute("""SELECT r.id AS run,r.source,r.stamp,r.mode,r.digest,a.compressed
                FROM runs r LEFT JOIN archives a ON a.run=r.id WHERE site=? ORDER BY r.id DESC""", (site,))
            return {"site": site, "runs": [dict(row) for row in rows]}
        saved = load(db, site, args.run) if action in ("approve", "compare") else None
    # Hash the validated namespace so case-insensitive filesystems cannot alias sites.
    database = review_database(site)
    if action == "compare":
        diff, stamp = reviews.compare(reviews.PREFIX + reviews._name(args.name), saved[1], database=database)
        return dict(diff, site=site, run=args.run, baseline_timestamp=stamp)
    request = SimpleNamespace(action="list" if action == "baselines" else action,
                              note=args.note, snapshot=args.run, name=args.name)
    return dict(reviews.execute(request, saved=saved, database=database), site=site)
