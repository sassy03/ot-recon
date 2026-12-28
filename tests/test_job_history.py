"""Offline Web execution and crash recovery using deterministic worker scheduling."""
from unittest.mock import Mock
import threading

import pytest

from ot_recon.core import engine, jobs
from ot_recon.core.job_history import JobHistory

pytest.importorskip("flask")
from ot_recon.webapp.api import create_app

URL = "/api/jobs"
AUTH = {"X-OT-Token": "test"}


def client():
    return create_app("test").test_client()


@pytest.fixture
def inline(monkeypatch):
    monkeypatch.setattr(threading.Thread, "start", lambda worker: worker.run())


def submit(c, command="history", args=None):
    return c.post(URL, headers=AUTH, json={"command": command, "args": args or []})


def test_restart_preserves_verdict_and_result_without_resubmission(inline, monkeypatch):
    def work(args, job):
        job.progress("read", 1, 2, "Reading")
        job.log("session-only-log")
        job.artifact("html", "sample.html")
        return jobs.JobResult("history", {"snapshots": []}, outcome={"state": "threshold_met", "exit_code": 3})

    handler = Mock(side_effect=work)
    monkeypatch.setattr(engine, "history_job", handler)
    first = client()
    identifier = submit(first).json["id"]
    path = URL + "/" + identifier
    assert not first.get(path, headers=AUTH).json["restored"]
    other = client()
    assert other.get(path).status_code == 401
    row, = other.get(URL, headers=AUTH).json["jobs"]
    assert row["id"] == identifier and row["restored"] and row["result_available"]
    assert row["progress"]["done"] == 1
    assert row["created"] <= row["started"] <= row["finished"]
    assert row["artifacts"] == [{"kind": "html", "path": "sample.html"}]
    events = other.get(path + "/events", headers=AUTH).json["events"]
    assert [e["type"] for e in events] == ["state", "progress", "artifact", "state"]
    assert other.get(path + "/events?after=2", headers=AUTH).json["events"] == events[2:]
    assert other.post(path + "/cancel", headers=AUTH).status_code == 409
    response = other.get(path + "/result", headers=AUTH)
    assert response.cache_control.no_store and response.json["result"]["data"] == {"snapshots": []}
    assert response.json["outcome"]["exit_code"] == 3
    assert handler.call_count == 1
    assert b"session-only-log" not in (engine.OUTPUT_DIR / "jobs.sqlite3").read_bytes()
    assert submit(other).json["id"] != identifier


@pytest.mark.parametrize("command,args", [("tags", ["192.0.2.1"]),
                                         ("passive", ["--pcap", "private.pcap", "--no-history"])])
def test_sensitive_payload_stays_session_only(inline, monkeypatch, command, args):
    def work(ns, job):
        job.progress("read", 0, 1, "private-label")
        return jobs.JobResult(command, {"text": "private-body"})

    monkeypatch.setattr(engine, command + "_job", work)
    c = client()
    path = URL + "/" + submit(c, command, args).json["id"]
    assert c.get(path + "/result", headers=AUTH).json["result"]["data"]["text"] == "private-body"
    assert client().get(path + "/result", headers=AUTH).json["result"] is None
    assert b"private" not in (engine.OUTPUT_DIR / "jobs.sqlite3").read_bytes()


def test_other_launcher_can_cancel_without_stealing_lease(monkeypatch):
    pending = []
    monkeypatch.setattr(threading.Thread, "start", lambda worker: pending.append(worker))
    work = Mock()
    monkeypatch.setattr(engine, "history_job", work)
    first = client()
    path = URL + "/" + submit(first).json["id"]
    second = client()
    assert second.get(path, headers=AUTH).json["status"] == "queued"
    assert submit(second).status_code == 409
    assert second.post(path + "/cancel", headers=AUTH).json["cancel_requested"]
    pending.pop().run()
    work.assert_not_called()
    assert second.get(path, headers=AUTH).json["outcome"]["state"] == "cancelled"


def test_running_cross_session_cancel(inline, monkeypatch):
    clock = [10]
    monkeypatch.setattr(jobs.time, "monotonic", lambda: clock[0])
    other = client()

    def work(ns, job):
        job.progress("read", 1, 3)
        path = URL + "/" + job.id
        assert other.get(path, headers=AUTH).json["progress"]["done"] == 1
        assert submit(other).status_code == 409
        assert other.post(path + "/cancel", headers=AUTH).status_code == 200
        clock[0] += 1
        job.check_cancelled()
        pytest.fail("worker ignored cancellation")

    monkeypatch.setattr(engine, "history_job", work)
    response = submit(client())
    assert response.json["status"] == "cancelled"
    row, = other.get(URL, headers=AUTH).json["jobs"]
    assert row["cancel_requested"] and row["status"] == "cancelled"


def test_abandoned_job_interrupted_only_after_release(inline, monkeypatch):
    store = JobHistory(engine.OUTPUT_DIR)
    job = jobs.Job("history")
    lease = store.claim(job)
    job._history = store
    try:
        job.set_status("running")
        job.progress("read", 2, 3)
        job.artifact("html", "partial.html")
        assert client().get(URL, headers=AUTH).json["jobs"][0]["status"] == "running"
    finally:
        lease.close()
    other = client()
    row, = other.get(URL, headers=AUTH).json["jobs"]
    assert row["outcome"] == {"state": "interrupted", "exit_code": None}
    assert row["status"] == "failed" and row["progress"]["done"] == 2
    assert row["artifacts"][0]["path"] == "partial.html"
    path = URL + "/" + job.id
    assert other.post(path + "/cancel", headers=AUTH).status_code == 409
    assert other.get(path, headers=AUTH).json["finished"] == row["finished"]
    assert submit(other).status_code == 202


def test_storage_failure_prevents_execution(monkeypatch):
    (engine.OUTPUT_DIR / "jobs.sqlite3").write_bytes(b"broken")
    work = Mock()
    monkeypatch.setattr(engine, "history_job", work)
    c = client()
    assert submit(c).status_code == 503
    work.assert_not_called()
    assert c.get(URL, headers=AUTH).status_code == 503


def test_local_cancel_survives_unavailable_storage(monkeypatch):
    manager = jobs.JobManager(JobHistory(engine.OUTPUT_DIR))
    job = jobs.Job("demo")
    def unavailable(identifier):
        raise jobs.HistoryUnavailable("Storage unavailable")
    monkeypatch.setattr(manager.history, "cancel", unavailable)
    assert manager.cancel(job) and job.cancelled
    assert job.history_error == "Storage unavailable"


def test_failed_diagnostics_remain_local(inline, monkeypatch):
    monkeypatch.setattr(engine, "history_job", Mock(side_effect=ValueError("private failure")))
    c = client()
    path = URL + "/" + submit(c).json["id"]
    assert c.get(path, headers=AUTH).json["error"] == "private failure"
    other = client().get(path, headers=AUTH)
    assert other.json["status"] == "failed" and other.json["outcome"]["exit_code"] == 1
    assert b"private failure" not in other.data
    assert b"private failure" not in (engine.OUTPUT_DIR / "jobs.sqlite3").read_bytes()


def test_worker_exit_releases_slot_and_records_failure(inline, monkeypatch):
    monkeypatch.setattr(engine, "history_job", Mock(side_effect=SystemExit(2)))
    first = client()
    path = URL + "/" + submit(first).json["id"]
    assert first.get(path, headers=AUTH).json["status"] == "failed"
    assert client().get(path, headers=AUTH).json["outcome"]["exit_code"] == 2
    assert submit(first).status_code == 202


def test_web_storage_uses_existing_lease(inline):
    c = client()
    response = submit(c, "storage", ["--operation", "status"])
    result = c.get(URL + "/" + response.json["id"] + "/result", headers=AUTH).json
    assert result["result"]["data"]["sessions"] == []
