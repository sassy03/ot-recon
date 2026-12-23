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

import contextlib
from dataclasses import dataclass, field
import io
import itertools
import queue
import sys
import threading
import time


class JobCancelled(BaseException):
    """Raised inside a job when the operator asked to cancel it.

    Inherits BaseException so broad `except Exception` handlers in pipeline
    code do not swallow the cancellation and keep working.
    """


_active_job = None
_active_lock = threading.Lock()


def set_active_job(job):
    """Bind the job that is currently running (one at a time)."""
    global _active_job
    with _active_lock:
        _active_job = job


def active_job():
    with _active_lock:
        return _active_job


def cancel_requested():
    job = active_job()
    return bool(job is not None and job.cancelled)


class _JobStream(io.TextIOBase):
    """sys.stdout/sys.stderr stand-in that turns each line into a job log event."""

    def __init__(self, job, level):
        self.job = job
        self.level = level
        self._buffer = ""

    @property
    def encoding(self):
        return "utf-8"

    errors = "replace"

    def isatty(self):
        return False

    def writable(self):
        return True

    def write(self, text):
        text = str(text)
        self._buffer += text
        while "\n" in self._buffer:
            line, self._buffer = self._buffer.split("\n", 1)
            self.job.log(line, level=self.level)
        return len(text)

    def flush(self):
        if self._buffer:
            line, self._buffer = self._buffer, ""
            self.job.log(line, level=self.level)


@contextlib.contextmanager
def capture_output(job, stdout_level="info", stderr_level="stderr"):
    """Route all print() output in this process to job.log for the block.

    One job runs at a time, so swapping the global streams is safe. Worker
    threads spawned by the job (fingerprinting) use the same sys.stdout and
    are captured too. Always restores the real streams.
    """

    old_out, old_err = sys.stdout, sys.stderr
    out = _JobStream(job, stdout_level)
    err = _JobStream(job, stderr_level)
    sys.stdout, sys.stderr = out, err
    try:
        yield
    finally:
        out.flush()
        err.flush()
        sys.stdout, sys.stderr = old_out, old_err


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
    outcome: dict = field(default_factory=lambda: {"state": "completed", "exit_code": 0})

    def to_dict(self):
        return {
            "command": self.command,
            "data": self.data,
            "artifacts": self.artifacts,
            "output_format": self.output_format,
            "outcome": self.outcome,
        }


class Job:
    """One run of one command. Events are numbered from 1 and kept in order."""

    def __init__(self, command, options=None):
        self.id = None
        self.command = command
        self.options = dict(options or {})
        self.status = "queued"
        self.result = None
        self.outcome = None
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

    def check_cancelled(self):
        """Raise JobCancelled when cancel() was called. Call between stages."""
        if self.cancelled:
            raise JobCancelled("job cancelled")


class ConsoleJob(Job):
    """CLI job: each log line is printed exactly as given.

    Level 'stderr' goes to stderr (context lines kept out of json/csv output);
    every other level goes to stdout.
    """

    def log(self, text, level="info"):
        print(text, file=sys.stderr if level == "stderr" else sys.stdout)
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
        set_active_job(job)
        try:
            with capture_output(job):
                result = work(job)
        except JobCancelled:
            job.log("[-] Job cancelled.")
            job.outcome = {"state": "cancelled", "exit_code": None}
            job.set_status("cancelled", outcome=job.outcome)
        except Exception as e:
            job.error = str(e)
            job.emit("error", message=str(e))
            job.outcome = {"state": "failed", "exit_code": getattr(e, "code", 1)}
            job.set_status("failed", outcome=job.outcome)
        else:
            job.result = result
            job.outcome = result.outcome
            job.emit("result", **result.to_dict())
            job.set_status("done", outcome=job.outcome)
        finally:
            set_active_job(None)
            with self._lock:
                self._busy = False

    def get(self, job_id):
        return self._jobs.get(job_id)

    def jobs(self):
        return list(self._jobs.values())
