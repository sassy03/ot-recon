# ot_recon/core/runner.py
#
# Single choke point for every external command OT-Recon runs (nmap, ip,
# ...). Two jobs:
#
#   1. Consistency - one place that actually calls subprocess.run, so the
#      tool can never shell out in a way the audit trail doesn't see.
#   2. Audit log - when configured, every command is appended to a JSON-
#      Lines file (output/audit/scan_<timestamp>.jsonl) with the exact argv,
#      purpose, timing and outcome. Asset owners and auditors routinely ask
#      "exactly what did your tool send to my network?" - this answers it.
#
# Auditing is opt-in via configure(); when unconfigured (e.g. in unit
# tests, library use) run() behaves exactly like subprocess.run.

import getpass
import json
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from ot_recon.core import jobs

_lock = threading.Lock()
_state = {"audit_path": None, "command_count": 0}


def configure(audit_path):
    """Start auditing to `audit_path` (a Path). Creates parent dirs."""
    path = Path(audit_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with _lock:
        _state["audit_path"] = path
        _state["command_count"] = 0


def reset():
    """Stop auditing and clear counters (always call when a scan ends)."""
    with _lock:
        _state["audit_path"] = None
        _state["command_count"] = 0


def audit_path():
    return _state["audit_path"]


def command_count():
    return _state["command_count"]


def _now():
    return datetime.now().astimezone().isoformat(timespec="milliseconds")


def log_event(event, **fields):
    """Append one event to the audit log (no-op when not configured).
    Never raises - a full disk must not abort a scan midway."""

    path = _state["audit_path"]
    if path is None:
        return

    record = {"ts": _now(), "event": event, **fields}
    line = json.dumps(record, default=str)

    try:
        with _lock:
            with open(path, "a", encoding="utf-8") as f:
                f.write(line + "\n")
    except OSError:
        pass


def current_user():
    try:
        return getpass.getuser()
    except Exception:
        return "unknown"


def _stop_process(proc):
    """Terminate a child process now, killing it if it does not exit."""
    try:
        proc.terminate()
    except OSError:
        pass
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass


def _run_cancellable(cmd, timeout=None, **kwargs):
    """Like subprocess.run, but kills the child when the active job is cancelled.

    Used only while a Job is active (the web UI). The CLI has no active job
    and keeps plain subprocess.run, so its behaviour is unchanged.
    """

    input_data = kwargs.pop("input", None)
    check = kwargs.pop("check", False)
    capture_output = kwargs.pop("capture_output", False)
    if capture_output:
        kwargs.setdefault("stdout", subprocess.PIPE)
        kwargs.setdefault("stderr", subprocess.PIPE)
    if input_data is not None:
        kwargs.setdefault("stdin", subprocess.PIPE)

    proc = subprocess.Popen(cmd, **kwargs)
    started = time.time()
    first_input = input_data

    try:
        while True:
            try:
                out, err = proc.communicate(input=first_input, timeout=0.1)
                break
            except subprocess.TimeoutExpired:
                first_input = None
                if jobs.cancel_requested():
                    _stop_process(proc)
                    try:
                        proc.communicate(timeout=2)
                    except Exception:
                        pass
                    raise jobs.JobCancelled("job cancelled")
                if timeout is not None and time.time() - started > timeout:
                    _stop_process(proc)
                    try:
                        out, err = proc.communicate(timeout=2)
                    except Exception:
                        out = err = None
                    raise subprocess.TimeoutExpired(cmd, timeout, output=out, stderr=err)
    except BaseException:
        if proc.poll() is None:
            _stop_process(proc)
        raise

    result = subprocess.CompletedProcess(cmd, proc.returncode, out, err)
    if check and proc.returncode:
        raise subprocess.CalledProcessError(proc.returncode, cmd, output=out, stderr=err)
    return result


def run(cmd, purpose="", **kwargs):
    """subprocess.run(cmd, **kwargs) plus an audit record. Exceptions
    (timeouts, missing binaries) are logged and re-raised unchanged so
    callers keep their existing error handling.

    While a web job is active the child is polled and stopped immediately
    when that job is cancelled (JobCancelled).
    """

    argv = [str(a) for a in cmd]
    started = time.time()

    with _lock:
        _state["command_count"] += 1

    try:
        if jobs.active_job() is not None:
            timeout = kwargs.pop("timeout", None)
            result = _run_cancellable(cmd, timeout=timeout, **kwargs)
        else:
            result = subprocess.run(cmd, **kwargs)
    except jobs.JobCancelled:
        log_event("command", purpose=purpose, argv=argv, status="cancelled",
                  duration_s=round(time.time() - started, 3))
        raise
    except subprocess.TimeoutExpired:
        log_event("command", purpose=purpose, argv=argv, status="timeout",
                  duration_s=round(time.time() - started, 3))
        raise
    except Exception as e:
        log_event("command", purpose=purpose, argv=argv, status="error",
                  error=repr(e), duration_s=round(time.time() - started, 3))
        raise

    log_event("command", purpose=purpose, argv=argv, status="completed",
              returncode=getattr(result, "returncode", None),
              duration_s=round(time.time() - started, 3))
    return result
