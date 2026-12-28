"""Persistent Web jobs scoped to one output root. Never replay submitted work."""

from contextlib import closing, contextmanager
import json
import sqlite3
import time

from .jobs import Event, HistoryUnavailable, Job, JobResult, TERMINAL


def _dump(value):
    return json.dumps(value, default=str, allow_nan=False, separators=(",", ":"))


class JobHistory:
    def __init__(self, root):
        self.root = root
        self.path = root / "jobs.sqlite3"

    @contextmanager
    def _db(self):
        try:
            with closing(sqlite3.connect(self.path, timeout=2)) as db, db:
                db.row_factory = sqlite3.Row
                db.execute("""CREATE TABLE IF NOT EXISTS jobs(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, command TEXT NOT NULL,
                    status TEXT NOT NULL, created REAL NOT NULL, started REAL, finished REAL,
                    cancel INTEGER DEFAULT 0, progress TEXT, outcome TEXT, error TEXT,
                    result TEXT, artifacts TEXT DEFAULT '[]')""")
                db.execute("""CREATE TABLE IF NOT EXISTS events(
                    job INTEGER, seq INTEGER, type TEXT, data TEXT, ts REAL,
                    PRIMARY KEY(job,seq))""")
                yield db
        except (OSError, sqlite3.Error, TypeError, ValueError, OverflowError) as exc:
            raise HistoryUnavailable("Job history unavailable. Check output storage and permissions.") from exc

    def lease(self):
        # A separate SQLite writer lock survives slow stages but not process death.
        # The connection moves from submitter to worker, never used concurrently.
        try:
            self.root.mkdir(parents=True, exist_ok=True)
            lease = sqlite3.connect(self.root / ".job-lock.sqlite3", timeout=0, check_same_thread=False)
        except (OSError, sqlite3.Error) as exc:
            raise HistoryUnavailable("Cannot open the output directory execution lock.") from exc
        try:
            lease.execute("BEGIN IMMEDIATE")
            return lease
        except sqlite3.Error as exc:
            lease.close()
            if "locked" in str(exc).lower():
                return None
            raise HistoryUnavailable("Cannot acquire the output directory execution lock.") from exc

    @staticmethod
    def _interrupt(db):
        # Caller owns the execution lock. No other Web worker can still be active.
        for row in db.execute("SELECT id FROM jobs WHERE status IN ('queued','running')").fetchall():
            stamp = time.time()
            outcome = {"state": "interrupted", "exit_code": None}
            error = "Worker stopped before recording completion. Check artifacts before repeating work."
            db.execute("UPDATE jobs SET status='failed', finished=?, outcome=?, error=? WHERE id=?",
                       (stamp, _dump(outcome), error, row["id"]))
            # Terminal status is authoritative even for clients past the last durable event.
            db.execute("""INSERT INTO events SELECT ?,coalesce(max(seq),0)+1,'state',?,?
                          FROM events WHERE job=?""",
                       (row["id"], _dump(dict(status="failed", outcome=outcome)), stamp, row["id"]))

    def recover(self):
        if not self.path.exists():
            return
        with self._db() as db:
            if not db.execute("SELECT 1 FROM jobs WHERE status IN ('queued','running') LIMIT 1").fetchone():
                return
        lease = self.lease()
        if lease is not None:
            with closing(lease), self._db() as db:
                self._interrupt(db)

    def claim(self, job):
        lease = self.lease()
        if lease is None:
            raise RuntimeError("a job is already running in this output directory")
        try:
            with self._db() as db:
                self._interrupt(db)
                job.id = str(db.execute("INSERT INTO jobs(command,status,created) VALUES (?,?,?)",
                                        (job.command, job.status, job.created)).lastrowid)
        except BaseException:
            lease.close()
            raise
        return lease

    def record(self, job, event):
        if event.type not in ("progress", "state", "artifact"):
            return
        data = event.data
        if event.type == "progress" and not job.retain_result:
            data = dict(data, label="")
        with self._db() as db:
            db.execute("INSERT INTO events VALUES(?,?,?,?,?)",
                       (job.id, event.seq, event.type, _dump(data), event.ts))
            if event.type == "progress":
                db.execute("UPDATE jobs SET progress=? WHERE id=?", (_dump(data), job.id))
            elif event.type == "artifact":
                db.execute("UPDATE jobs SET artifacts=? WHERE id=?", (_dump(job.artifacts), job.id))
            elif data["status"] in TERMINAL:
                result = _dump(job.result.to_dict()) if job.retain_result and job.result else None
                error = "Job failed. Detailed diagnostics were session-only." if job.error else None
                db.execute("""UPDATE jobs SET status=?,finished=?,outcome=?,error=?,result=? WHERE id=?""",
                           (data["status"], event.ts, _dump(job.outcome), error, result, job.id))
            else:
                db.execute("UPDATE jobs SET status=?,started=? WHERE id=?", (data["status"], event.ts, job.id))

    def cancel(self, identifier):
        with self._db() as db:
            return bool(db.execute("UPDATE jobs SET cancel=1 WHERE id=? AND status IN ('queued','running')",
                                   (identifier,)).rowcount)

    def requested(self, identifier):
        with self._db() as db:
            row = db.execute("SELECT cancel FROM jobs WHERE id=?", (identifier,)).fetchone()
            return bool(row and row["cancel"])

    @staticmethod
    def _summary(row):
        return dict(id=str(row["id"]), command=row["command"], status=row["status"], error=row["error"],
                    created=row["created"], started=row["started"], finished=row["finished"],
                    cancel_requested=bool(row["cancel"]), progress=json.loads(row["progress"] or "null"),
                    outcome=json.loads(row["outcome"] or "null"), artifacts=json.loads(row["artifacts"]),
                    restored=True, result_available=bool(row["available"]))

    _SELECT = """SELECT id,command,status,created,started,finished,cancel,progress,outcome,error,
                        artifacts,result IS NOT NULL AS available FROM jobs"""

    def summaries(self):
        if not self.path.exists():
            return []
        self.recover()
        with self._db() as db:
            return [self._summary(row) for row in db.execute(self._SELECT + " ORDER BY id")]

    def get(self, identifier):
        if not self.path.exists() or not identifier.isdecimal() or len(identifier) > 19:
            return None
        self.recover()
        with self._db() as db:
            db.execute("BEGIN")
            row = db.execute(self._SELECT + " WHERE id=?", (identifier,)).fetchone()
            if not row or str(row["id"]) != identifier:
                return None
            info = self._summary(row)
            job = Job(info["command"])
            for field in ("id", "status", "error", "created", "started", "finished", "artifacts", "outcome"):
                setattr(job, field, info[field])
            job.restored = True
            job.cancelled = info["cancel_requested"]
            job.last_progress = info["progress"]
            if info["result_available"]:
                payload = db.execute("SELECT result FROM jobs WHERE id=?", (identifier,)).fetchone()[0]
                job.result = JobResult(**json.loads(payload))
            for event in db.execute("SELECT * FROM events WHERE job=? ORDER BY seq", (identifier,)):
                job._events.append(Event(event["seq"], event["type"], json.loads(event["data"]), event["ts"]))
            return job
