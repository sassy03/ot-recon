# ot_recon/core/jobs.py
#
# Job model shared by the CLI wrappers in main.py and the future localhost
# web UI. An engine function (ot_recon/core/engine.py) does the work and
# reports what happens as Events on a Job:
#
#   log       one line of text the operator would have seen on the console
#   progress  stage / done / total for a progress bar
#   artifact  a file the run wrote (JSON, CSV, HTML, snapshot, audit log)
#   state     queued / running / done / failed / cancelled
#   result    the final JobResult payload
#   error     failure message when a job raises
#
# The CLI uses ConsoleJob, which prints log lines exactly as given, so its
# output stays byte-identical to the old print() calls. A web front-end can
# use Job directly: it keeps every event in order and lets callers subscribe
# to new ones.

from dataclasses import dataclass, field
import itertools
import queue
import threading
import time


@dataclass
class Event:
    seq: int
    type: str
    data: dict
    ts: float = field(default_factory=time.time)

    def to_dict(self):
        return {"seq": self.seq, "type": self.type, "data": self.data, "ts": self.ts}


@dataclass
class JobResult:
    command: str
    data: object = None
    artifacts: list = field(default_factory=list)
    output_format: str | None = None

    def to_dict(self):
        return {
            "command": self.command,
            "data": self.data,
            "artifacts": self.artifacts,
            "output_format": self.output_format,
        }


class Job:
    """One run of one command. Events are numbered from 1 and kept in order."""

    def __init__(self, command, options=None):
        self.id = None
        self.command = command
        self.options = dict(options or {})
        self.status = "queued"
        self.result = None
        self.error = None
        self.cancelled = False
        self._events = []
        self._subscribers = []
        self._lock = threading.Lock()
        self._seq = itertools.count(1)

    def emit(self, type, **data):
        with self._lock:
            event = Event(next(self._seq), type, data)
            self._events.append(event)
            subscribers = list(self._subscribers)
        for subscriber in subscribers:
            subscriber.put(event)
        return event

    def log(self, text, level="info"):
        return self.emit("log", level=level, text=str(text))

    def progress(self, stage, done, total=None, label=""):
        return self.emit("progress", stage=stage, done=done, total=total, label=label)

    def artifact(self, kind, path):
        return self.emit("artifact", kind=kind, path=str(path))

    def set_status(self, status, **data):
        self.status = status
        return self.emit("state", status=status, **data)

    def subscribe(self):
        """Return a Queue that receives every event emitted from now on."""
        q = queue.Queue()
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q):
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def events(self, after_seq=0):
        """Stored events with seq > after_seq, oldest first."""
        with self._lock:
            return [e for e in self._events if e.seq > after_seq]

    def cancel(self):
        self.cancelled = True


class ConsoleJob(Job):
    """CLI job: each log line is printed exactly as given."""

    def log(self, text, level="info"):
        print(text)
        return super().log(text, level=level)


class JobManager:
    """Runs one job at a time on a background thread.

    Commands share working files under output/ (scan clears them first), so
    running two at once is unsafe. A second submit() is refused while a job
    is active; a queue can be added later if the web UI needs one.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._jobs = {}
        self._ids = itertools.count(1)
        self._busy = False

    def submit(self, command, options, work):
        """Run work(job) in the background and return the Job.

        `work` must return a JobResult. Raises RuntimeError when a job is
        already running.
        """
        with self._lock:
            if self._busy:
                raise RuntimeError("a job is already running")
            self._busy = True
            job = Job(command, options)
            job.id = str(next(self._ids))
            self._jobs[job.id] = job

        thread = threading.Thread(target=self._run, args=(job, work), daemon=True)
        thread.start()
        return job

    def _run(self, job, work):
        job.set_status("running")
        try:
            result = work(job)
        except Exception as e:
            job.error = str(e)
            job.emit("error", message=str(e))
            job.set_status("failed")
        else:
            job.result = result
            job.emit("result", **result.to_dict())
            job.set_status("done")
        finally:
            with self._lock:
                self._busy = False

    def get(self, job_id):
        return self._jobs.get(job_id)

    def jobs(self):
        return list(self._jobs.values())
