import pytest

pytest.importorskip("flask")

from ot_recon.core import config, engine, jobs
from ot_recon.webapp.api import create_app

HEADERS = {"X-OT-Token": "testing"}
SITE = {"name": "Line 1", "yaml": "output: {format: csv}", "reason": "initial"}


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "DEFAULT_CONFIG_PATH", tmp_path / "missing.yaml")
    return create_app("testing").test_client()


def test_settings_require_auth_and_redact(client, monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "secret-do-not-log")
    for url in ("sites", "diagnostics", "sites/1"):
        assert client.get("/api/settings/" + url).status_code == 401
    for url in ("sites", "preview"):
        assert client.post("/api/settings/" + url, json=SITE).status_code == 401
    result = client.post("/api/settings/preview", json=SITE, headers=HEADERS)
    assert result.cache_control.no_store
    assert b"secret-do-not-log" not in result.data
    assert result.json["credential"] == "Environment"
    assert client.get("/api/settings/sites", headers=HEADERS).json["sites"] == []
    for text in ("cve: {api_key: secret-do-not-log}", "cve: [secret-do-not-log"):
        response = client.post("/api/settings/sites", json=dict(SITE, yaml=text), headers=HEADERS)
        assert response.status_code == 400 and b"secret-do-not-log" not in response.data


def test_managed_job_pins_exact_revision(client, monkeypatch):
    saved = client.post("/api/settings/sites", json=SITE, headers=HEADERS).json
    picked = {"site": saved["site"], "revision": saved["revision"]}
    assert client.get("/api/settings/sites/1", headers=HEADERS).json == saved
    body = {"command": "passive", "args": ["--pcap", "test.pcap"], "managed": picked}
    manager = client.application.config["OT_MANAGER"]
    pending = []
    def submit(command, options, work):
        pending.append(work)
        return jobs.Job(command)
    monkeypatch.setattr(manager, "submit", submit)
    monkeypatch.setattr(engine, "passive_job", lambda ns, job: engine._job_config(ns, job))
    post = lambda obj: client.post("/api/jobs", headers=HEADERS, json=obj)
    assert post(dict(body, args=body["args"] + ["--config", "another"])).status_code == 400
    assert post(body).status_code == 202
    update = dict(SITE, yaml="{}", site=picked["site"], expected=picked["revision"])
    assert client.post("/api/settings/sites", json=update, headers=HEADERS).status_code == 200
    assert client.post("/api/settings/sites", json=update, headers=HEADERS).status_code == 409
    assert post(body).status_code == 409
    assert len(pending) == 1
    assert pending[0](jobs.Job("passive"))["output"]["format"] == "csv"


def test_preview_structured_diff_and_restore(client):
    post = lambda path, obj: client.post("/api/settings/" + path, headers=HEADERS, json=obj)
    first = post("sites", SITE).json
    response = post("preview", dict(SITE, site=first["site"], structured={"output": {"format": "html"}}))
    assert "html" in response.json["yaml"] and "csv" in response.json["changes"]
    second = post("sites", dict(SITE, site=1, expected=1, yaml=response.json["yaml"])).json
    old = post("preview", {"site": 1, "restore": 1}).json
    assert old["yaml"] == SITE["yaml"]
    assert post("sites", dict(SITE, site=1, restore=1, expected=second["revision"])).json["yaml"] == old["yaml"]
    assert client.get("/api/settings/diagnostics", headers=HEADERS).json["cache_entries"] == 0


@pytest.mark.parametrize("command,args", [
    ("scan", ["192.0.2.1", "--dry-run"]),
    ("passive", ["--pcap", "example.pcap"]),
    ("tags", ["192.0.2.1"]),
])
def test_revision_isolated_from_job_metadata(client, monkeypatch, command, args):
    monkeypatch.setenv("NVD_API_KEY", "private")
    client.post("/api/settings/sites", json=SITE, headers=HEADERS)
    manager = client.application.config["OT_MANAGER"]
    def submit(name, options, work):
        assert "private" not in str(options)
        job = jobs.Job(name)
        assert work(job)["output"]["format"] == "csv"
        assert "private" not in str(job.events())
        return job
    monkeypatch.setattr(manager, "submit", submit)
    monkeypatch.setattr(engine, command + "_job", engine._job_config)
    body = {"command": command, "args": args, "managed": {"site": 1, "revision": 1}}
    assert client.post("/api/jobs", headers=HEADERS, json=body).status_code == 202


def test_diagnostics_from_recorded_results(client, monkeypatch):
    from ot_recon.core import cve_cache
    monkeypatch.setattr("ot_recon.webapp.settings.time.time", lambda: 120)
    cve_cache.save_cache({"private-name": {"fetched_at": 90, "results": []}})
    engine.history.save_snapshot([
        {"cve_status": {"live": {"state": "cache_hit"}}},
        {"cve_status": {"live": {"state": "failed", "reason": "HTTP 429 (rate limited)"}}},
    ], meta={"cve_live": True})
    result = client.get("/api/settings/diagnostics", headers=HEADERS)
    assert result.json["age_seconds"] == 30 and "1 cached" in result.json["summary"]
    assert "429" in result.json["failure"]
    assert b"private-name" not in result.data


def test_managed_capture_persists_only_revision_metadata(client, monkeypatch, tmp_path):
    from tests.test_passive import _write_pcap, _udp_frame

    capture = _write_pcap(tmp_path / "sample.pcap", [
        _udp_frame("10.0.0.1", "10.0.0.2", 502, 6021, b"")])
    monkeypatch.setenv("NVD_API_KEY", "never-serialize-this-key")
    saved = client.post("/api/settings/sites", json=SITE, headers=HEADERS).json
    result = []
    def submit(name, options, work):
        job = jobs.Job(name, options)
        result.append(work(job))
        return job
    monkeypatch.setattr(client.application.config["OT_MANAGER"], "submit", submit)
    body = {"command": "passive", "args": ["--pcap", str(capture)],
            "managed": {"site": saved["site"], "revision": saved["revision"]}}
    assert client.post("/api/jobs", headers=HEADERS, json=body).status_code == 202
    assert result[0].output_format == "csv"
    snapshot, = engine.history.list_snapshots()
    assert "never-serialize-this-key" not in snapshot.read_text(encoding="utf-8")
    metadata = engine.history.load_current_snapshot(snapshot)["scan"]["site_configuration"]
    assert metadata == dict(body["managed"], name=SITE["name"])
