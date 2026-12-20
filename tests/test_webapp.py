import sys
import threading
import time
from unittest.mock import patch

import pytest

pytest.importorskip("flask")

from ot_recon.core import engine, jobs
from ot_recon.webapp.api import create_app

TOKEN = "test-token"
HEADERS = {"X-OT-Token": TOKEN}


def _client():
    app = create_app(TOKEN)
    app.testing = True
    return app.test_client(), app


def _wait(job, timeout=3.0):
    deadline = time.time() + timeout
    while job.status not in ("done", "failed", "cancelled") and time.time() < deadline:
        time.sleep(0.01)
    return job


def test_api_requires_token_except_health_and_static():
    client, _ = _client()

    assert client.get("/").status_code == 401
    assert client.get("/api/jobs").status_code == 401
    assert client.post("/api/jobs", json={"command": "scan", "args": []}).status_code == 401
    assert client.get("/api/health").status_code == 200
    assert client.get("/static/style.css").status_code == 200
    assert client.get("/?token=" + TOKEN).status_code == 200


def test_bad_command_and_bad_args_are_rejected_before_any_job():
    client, _ = _client()

    r = client.post("/api/jobs", json={"command": "bogus", "args": []}, headers=HEADERS)
    assert r.status_code == 400

    r = client.post("/api/jobs", json={"command": "scan", "args": []}, headers=HEADERS)
    assert r.status_code == 400
    assert "target" in r.get_json()["error"]


def test_tags_job_emits_log_progress_and_result():
    client, app = _client()
    result = jobs.JobResult(command="tags", data={"vendor": "siemens",
                                                  "summary": {"cpu_state": "RUN"}})

    def fake_tags(args, job):
        job.log("[+] Detected Siemens")
        job.progress("detect", 1, 1, "vendor found")
        return result

    with patch.object(engine, "tags_job", side_effect=fake_tags):
        r = client.post(
            "/api/jobs",
            json={"command": "tags", "args": ["10.0.0.5", "--vendor", "siemens"]},
            headers=HEADERS,
        )
        assert r.status_code == 202
        job_id = r.get_json()["id"]
        job = _wait(app.config["OT_MANAGER"].get(job_id))
        assert job.status == "done"

    events = client.get(f"/api/jobs/{job_id}/events?after=0", headers=HEADERS).get_json()
    assert events["status"] == "done"
    assert any(e["type"] == "log" and e["data"]["text"] == "[+] Detected Siemens"
               for e in events["events"])
    assert any(e["type"] == "progress" and e["data"]["stage"] == "detect"
               for e in events["events"])

    # after=<last seq> returns nothing new
    last = events["events"][-1]["seq"]
    tail = client.get(f"/api/jobs/{job_id}/events?after={last}", headers=HEADERS).get_json()
    assert tail["events"] == []

    payload = client.get(f"/api/jobs/{job_id}/result", headers=HEADERS).get_json()
    assert payload["result"]["data"]["vendor"] == "siemens"


def test_scan_job_without_console_renderer_runs_headless():
    client, app = _client()
    result = jobs.JobResult(command="scan", data={"hosts": [], "scan": {}})

    def fake_scan(args, job, on_report=None):
        assert on_report is None  # the web server never asks for console rendering
        job.log("[+] Scan profile: safe")
        return result

    with patch.object(engine, "scan_job", side_effect=fake_scan):
        r = client.post(
            "/api/jobs",
            json={"command": "scan", "args": ["10.0.0.0/24", "--profile", "safe"]},
            headers=HEADERS,
        )
        assert r.status_code == 202
        job = _wait(app.config["OT_MANAGER"].get(r.get_json()["id"]))
        assert job.status == "done"


def test_second_job_while_busy_returns_409():
    client, app = _client()
    release = threading.Event()

    def slow_scan(args, job, on_report=None):
        release.wait(3)
        return jobs.JobResult(command="scan", data={"hosts": [], "scan": {}})

    with patch.object(engine, "scan_job", side_effect=slow_scan):
        first = client.post("/api/jobs",
                            json={"command": "scan", "args": ["10.0.0.0/24"]},
                            headers=HEADERS)
        assert first.status_code == 202

        second = client.post("/api/jobs",
                             json={"command": "scan", "args": ["10.0.0.0/24"]},
                             headers=HEADERS)
        assert second.status_code == 409

        release.set()
        job = _wait(app.config["OT_MANAGER"].get(first.get_json()["id"]))
        assert job.status == "done"


def test_unknown_job_returns_404():
    client, _ = _client()
    assert client.get("/api/jobs/999", headers=HEADERS).status_code == 404
    assert client.get("/api/jobs/999/events", headers=HEADERS).status_code == 404


def test_job_prints_go_to_job_log_not_server_console(capsys):
    client, app = _client()

    def noisy(args, job):
        print("[+] pipeline stdout line")
        print("[-] pipeline stderr line", file=sys.stderr)
        return jobs.JobResult(command="tags", data={"ok": True})

    with patch.object(engine, "tags_job", side_effect=noisy):
        r = client.post("/api/jobs", json={"command": "tags", "args": ["10.0.0.5"]},
                        headers=HEADERS)
        assert r.status_code == 202
        job = _wait(app.config["OT_MANAGER"].get(r.get_json()["id"]))
        assert job.status == "done"

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""
    logs = {(e.data["text"], e.data["level"]) for e in job.events() if e.type == "log"}
    assert ("[+] pipeline stdout line", "info") in logs
    assert ("[-] pipeline stderr line", "stderr") in logs


def test_cancel_endpoint_stops_a_running_job():
    client, app = _client()
    entered = threading.Event()

    def slow_scan(args, job, on_report=None):
        job.log("[+] started")
        entered.set()
        while True:
            job.check_cancelled()
            time.sleep(0.01)

    with patch.object(engine, "scan_job", side_effect=slow_scan):
        r = client.post("/api/jobs", json={"command": "scan", "args": ["10.0.0.0/24"]},
                        headers=HEADERS)
        job_id = r.get_json()["id"]
        assert entered.wait(2)

        c = client.post(f"/api/jobs/{job_id}/cancel", headers=HEADERS)
        assert c.status_code == 200
        assert c.get_json()["cancel_requested"] is True

        job = _wait(app.config["OT_MANAGER"].get(job_id))
        assert job.status == "cancelled"
        states = [e.data["status"] for e in job.events() if e.type == "state"]
        assert states[-1] == "cancelled"

        again = client.post(f"/api/jobs/{job_id}/cancel", headers=HEADERS)
        assert again.status_code == 409


def test_cancel_stops_a_real_subprocess_in_a_manager_job():
    from ot_recon.core import runner

    manager = jobs.JobManager()
    started = threading.Event()

    def work(job):
        started.set()
        runner.run(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            purpose="test",
        )
        return jobs.JobResult(command="scan", data={})

    job = manager.submit("scan", {}, work)
    assert started.wait(2)
    time.sleep(0.3)
    cancelled_at = time.time()
    job.cancel()
    _wait(job, timeout=5)

    assert job.status == "cancelled"
    assert time.time() - cancelled_at < 5


def test_scan_job_cancelled_before_start_sends_nothing():
    from ot_recon.webapp.api import parse_command_args

    ns = parse_command_args("scan", ["10.0.0.0/24"])
    job = jobs.Job("scan")
    job.cancel()

    with patch.object(engine, "discover_hosts") as discover:
        with pytest.raises(jobs.JobCancelled):
            engine.scan_job(ns, job)

    discover.assert_not_called()
