import json
import sys
import threading
import time
from unittest.mock import patch

import pytest

pytest.importorskip("flask")

from ot_recon.core import engine, jobs
from ot_recon.webapp.api import create_app, parse_command_args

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
    assert client.get("/static/workspace.js").status_code == 200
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


@pytest.mark.parametrize("command,args", [
    ("scan", ["10.0.0.0/24"]),
    ("tags", ["10.0.0.5"]),
    ("passive", ["--pcap", "capture.pcap"]),
    ("drift", []),
    ("review", ["list"]),
    ("diff", []),
    ("history", []),
    ("report", []),
    ("demo", []),
])
def test_every_web_command_dispatches_to_its_engine_job(command, args):
    client, app = _client()
    seen = {}

    def fake(ns, job):
        seen["command"] = ns.command
        return jobs.JobResult(command=command, data={"ok": True})

    with patch.object(engine, f"{command}_job", side_effect=fake):
        r = client.post("/api/jobs", json={"command": command, "args": args},
                        headers=HEADERS)
        assert r.status_code == 202
        job = _wait(app.config["OT_MANAGER"].get(r.get_json()["id"]))

    assert job.status == "done"
    assert seen["command"] == command


def _write_snap(name, hosts):
    d = engine.history.HISTORY_DIR
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{name}.json").write_text(json.dumps(
        {"timestamp": name, "host_count": len(hosts), "hosts": hosts}))


def test_history_diff_and_drift_jobs_read_saved_snapshots():
    _write_snap("20260101_000000", [{"ip": "10.0.0.1"}])
    _write_snap("20260102_000000", [{"ip": "10.0.0.1"}, {"ip": "10.0.0.2"}])

    hist = engine.history_job(parse_command_args("history", []), jobs.Job("history"))
    assert hist.data["total"] == 2
    assert hist.data["snapshots"][0]["hosts"] == 2

    diff = engine.diff_job(parse_command_args("diff", []), jobs.Job("diff"))
    assert diff.data["new_hosts"] == ["10.0.0.2"]
    assert diff.data["baseline_timestamp"] == "20260101_000000"

    drift = engine.drift_job(parse_command_args("drift", []), jobs.Job("drift"))
    assert drift.data["baseline"] == "20260101_000000"
    assert drift.data["latest"] == "20260102_000000"
    assert isinstance(drift.data["drift"], dict)


def test_report_and_demo_jobs_write_html_files():
    _write_snap("20260101_000000", [{"ip": "10.0.0.1"}])

    rep = engine.report_job(parse_command_args("report", []), jobs.Job("report"))
    assert rep.data["path"].endswith(".html")
    assert engine.Path(rep.data["path"]).is_file()

    demo = engine.demo_job(parse_command_args("demo", []), jobs.Job("demo"))
    assert demo.data["path"].endswith(".html")
    assert engine.Path(demo.data["path"]).is_file()


def test_passive_job_missing_capture_is_a_clear_error():
    ns = parse_command_args("passive", ["--pcap", "missing.pcap"])
    with pytest.raises(engine.EngineError, match="Capture file not found"):
        engine.passive_job(ns, jobs.Job("passive"))


def test_scan_job_cancelled_before_start_sends_nothing():
    ns = parse_command_args("scan", ["10.0.0.0/24"])
    job = jobs.Job("scan")
    job.cancel()

    with patch.object(engine, "discover_hosts") as discover:
        with pytest.raises(jobs.JobCancelled):
            engine.scan_job(ns, job)

    discover.assert_not_called()


def test_passive_job_reports_quality_for_partial_file(tmp_path, monkeypatch):
    from tests.test_passive import _write_pcap, _udp_frame

    monkeypatch.setattr(engine, "OUTPUT_DIR", tmp_path)
    frame = _udp_frame("10.0.0.1", "10.0.0.2", 502, 6021, b"")
    path = _write_pcap(tmp_path / "test.pcap", [frame, b"x"])
    args = parse_command_args("passive", ["--pcap", str(path), "--no-history"])
    job = jobs.Job("passive")
    scan = engine.passive_job(args, job).data["scan"]
    assert scan["passive"]["quality"]["undecodable"] == 1
    assert scan["passive"]["packets_analysed"] == 1
    assert any("Undecodable frames" in gap for gap in scan["coverage"]["gaps"])


def test_web_review_uses_same_snapshot_and_decision(tmp_path, monkeypatch):
    from ot_recon.core import reviews, history

    monkeypatch.setattr(reviews, "DATABASE", tmp_path / "review.sqlite3")
    old = history.save_snapshot([], history_dir=tmp_path)
    latest = history.save_snapshot([{"ip": "10.0.0.1"}], history_dir=tmp_path)

    def run(command, args):
        ns = parse_command_args(command, args)
        return getattr(engine, f"{command}_job")(ns, jobs.Job(command)).data

    run("review", ["approve", "--name=line1", "--note=reviewed", "--snapshot=" + str(old)])
    args = ["--baseline", "approved:line1", "--latest", str(latest)]
    data = run("drift", args)
    key = data["drift"]["events"][0]["event_id"]
    run("review", ["ack", "--name=line1", "--note=confirmed", "--snapshot=" + data["latest_file"],
                   "--event=" + key])
    assert run("drift", args)["drift"]["review"]["acknowledged"] == 1


def test_history_migration_registers_a_separate_artifact(tmp_path):
    source = tmp_path / "original.json"
    source.write_text('{"schema_version": 1, "hosts": []}')
    out = tmp_path / "upgraded.json"
    args = parse_command_args("history", ["--migrate", str(source), "--out", str(out)])
    result = engine.history_job(args, jobs.Job("history"))
    assert result.artifacts == [{"kind": "snapshot", "path": str(out)}]
    assert result.data["from_version"] == 1
    assert engine.history.load_snapshot(out)["schema_version"] == engine.history.SCHEMA_VERSION
    assert engine.history.load_snapshot(source)["schema_version"] == 1


def test_assets_cli_and_web_share_registry(tmp_path, monkeypatch, capsys):
    from ot_recon import main
    from tests.test_assets import DEVICE, saved

    source = saved(tmp_path, "cli", DEVICE)
    monkeypatch.setattr(sys, "argv", ["ot-recon", "assets", "reconcile", "--snapshot", str(source)])
    main.main()
    identifier = json.loads(capsys.readouterr().out)["observations"][0]["asset"]
    args = parse_command_args("assets", ["show", "--id", identifier])
    assert engine.assets_job(args, jobs.Job("assets")).data["latest_ip"] == DEVICE["ip"]


@pytest.mark.parametrize("suffix", ["", "/inventory", "/report"])
def test_dashboard_requires_token(suffix):
    client, _ = _client()
    assert client.get("/api/dashboard" + suffix).status_code == 401


def test_dashboard_projects_recent_history_without_mutation():
    client, _ = _client()
    for i in range(10):
        _write_snap(f"2026010{i}_000000", [{"ip": "192.0.2.1", "risk_severity": "High",
                                            "raw": "private"}, {"ip": "192.0.2.2"}])
    broken = engine.history.HISTORY_DIR / "z.json"
    broken.write_text("invalid")
    assert client.get("/api/dashboard?limit=999", headers=HEADERS).status_code == 400
    result = client.get("/api/dashboard?limit=10", headers=HEADERS).get_json()
    assert result["total"] == 11 and result["skipped"] == ["z.json"]
    assert len(result["snapshots"]) == 9
    latest = result["snapshots"][0]
    assert latest["timestamp"] == "20260109_000000"
    assert (latest["hosts"], latest["high"], latest["unrated"]) == (2, 1, 1)
    response = client.get("/api/dashboard/inventory", query_string={"name": latest["name"]}, headers=HEADERS)
    assert response.cache_control.no_store
    assert response.get_json()["hosts"][0] == {"ip": "192.0.2.1", "risk_severity": "High"}
    assert "schema_version" not in json.loads((engine.history.HISTORY_DIR / latest["name"]).read_text())
    assert client.get("/api/dashboard/inventory?name=z.json", headers=HEADERS).status_code == 422
    assert client.get("/api/jobs", headers=HEADERS).get_json()["jobs"] == []


def test_dashboard_only_downloads_direct_report_files():
    client, _ = _client()
    root = engine.OUTPUT_DIR
    root.mkdir(parents=True, exist_ok=True)
    (root / "report one.html").write_text("<script>example</script>")
    (root / "brief.pdf").write_bytes(b"%PDF-test")
    (root / "ignore.json").write_text("{}")
    (root / "nested").mkdir()
    (root / "nested" / "private.html").write_text("private")
    reports = client.get("/api/dashboard", headers=HEADERS).get_json()["reports"]
    assert {row["name"] for row in reports} == {"report one.html", "brief.pdf"}
    with client.get("/api/dashboard/report?name=brief.pdf", headers=HEADERS) as response:
        assert response.data == b"%PDF-test"
        assert response.headers["Content-Disposition"].startswith("attachment")
    with client.get("/api/dashboard/report?name=report+one.html", headers=HEADERS) as response:
        assert response.mimetype == "application/octet-stream"
        assert response.headers["Content-Disposition"].startswith("attachment")
        assert response.cache_control.no_store and response.data.startswith(b"<script>")
    for name in ("ignore.json", "../report one.html", "nested/private.html", str(root / "report one.html")):
        for endpoint in ("report", "inventory"):
            assert client.get("/api/dashboard/" + endpoint, headers=HEADERS,
                              query_string={"name": name}).status_code == 404


@pytest.mark.parametrize("threshold,state,code", [
    ("high", "threshold_met", 3), ("critical", "changes", 0), ("none", "changes", 0),
])
def test_web_drift_terminal_verdict_retains_results(monkeypatch, threshold, state, code):
    client, app = _client()
    _write_snap("20260101_000000", [{"ip": "192.0.2.1", "firmware": "1"}])
    _write_snap("20260102_000000", [{"ip": "192.0.2.1", "firmware": "2"}])
    monkeypatch.setattr(threading.Thread, "start", lambda thread: thread.run())
    response = client.post("/api/jobs", headers=HEADERS, json={
        "command": "drift", "args": ["--fail-on", threshold, "--format", "json"]})
    assert response.status_code == 202
    path = "/api/jobs/" + response.json["id"]
    result = client.get(path + "/result", headers=HEADERS).json
    verdict = result["outcome"]
    assert result["status"] == "done" and result["error"] is None
    assert verdict["state"] == state and verdict["exit_code"] == code
    assert verdict["threshold"] == threshold and verdict["worst"] == "high"
    assert result["result"]["data"]["drift"]["events"]
    assert result["result"]["outcome"] == verdict
    assert client.get(path, headers=HEADERS).json["outcome"] == verdict
    assert client.get("/api/jobs", headers=HEADERS).json["jobs"][0]["outcome"] == verdict
    assert client.get(path + "/events", headers=HEADERS).json["events"][-1]["data"]["outcome"] == verdict
