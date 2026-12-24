"""Notification policy and outcomes with no network transport."""
import json
import threading
from unittest.mock import MagicMock
from urllib.error import URLError

import pytest

pytest.importorskip("flask")
from ot_recon.core import alerting, engine
from ot_recon.webapp.api import create_app
from ot_recon.webapp.notifications import destinations

HEADERS = {"X-OT-Token": "test"}
URL = "https://notify.invalid/path?key=sensitive"


@pytest.mark.parametrize("raw", ["", "[]", '{"a":"http://example.org"}', '{"a":"https://user@host"}',
                                  '{"a":"https://example.org","a":"https://other.invalid"}',
                                  '{"a":"https://example.org:65536"}'])
def test_malformed_policy_disables_delivery(monkeypatch, raw):
    monkeypatch.setenv("OT_RECON_WEBHOOKS", raw)
    with pytest.raises(ValueError):
        destinations()
    client = create_app("test").test_client()
    assert client.get("/api/notifications", headers=HEADERS).json["error"]
    response = client.post("/api/jobs", headers=HEADERS, json={"command":"drift", "args":["--webhook", URL]})
    assert response.status_code == 400


@pytest.fixture
def app(monkeypatch):
    monkeypatch.setenv("OT_RECON_WEBHOOKS", json.dumps({"ops": URL}))
    monkeypatch.setattr(threading.Thread, "start", lambda thread: thread.run())
    return create_app("test")


def test_names_only_and_preflight_validation(app):
    client = app.test_client()
    assert client.get("/api/notifications").status_code == 401
    names = client.get("/api/notifications", headers=HEADERS)
    assert names.json["names"] == ["ops"] and URL.encode() not in names.data
    for command, args in [
        ("drift", ["--webhook", URL]), ("drift", ["--webhook=unknown"]),
        ("drift", ["--webhook-timeout", "nan"]), ("drift", ["--webhook-timeout", "-1"]),
        ("passive", ["--pcap", "x", "--cve-timeout", "0"]),
        ("passive", ["--pcap", "x", "--webhook", "ops"]),
        ("scan", ["192.0.2.1", "--dry-run", "--compare", "old", "--webhook", "ops"]),
    ]:
        response = client.post("/api/jobs", headers=HEADERS, json={"command":command, "args":args})
        assert response.status_code == 400 and b"sensitive" not in response.data
    assert not app.config["OT_MANAGER"].jobs()


@pytest.mark.parametrize("delivery", ["failed", "sent", "skipped"])
def test_delivery_preserves_threshold_and_redacts_url(app, monkeypatch, delivery):
    opener = MagicMock()
    if delivery == "failed":
        opener.open.side_effect = URLError(URL)
    else:
        opener.open.return_value.__enter__.return_value.status = 204

    def build(handler):
        assert handler.redirect_request(None, None, 307, "", {}, "https://other.invalid") is None
        return opener
    monkeypatch.setattr(alerting.urllib.request, "build_opener", build)
    for value in ("1", "1" if delivery == "skipped" else "2"):
        engine.history.save_snapshot([{"ip":"192.0.2.1", "firmware":value}])
    client = app.test_client()
    response = client.post("/api/jobs", headers=HEADERS, json={"command":"drift",
        "args":["--webhook", "ops", "--webhook-timeout", "4.5", "--fail-on", "high"]})
    assert response.status_code == 202
    job = app.config["OT_MANAGER"].get(response.json["id"])
    assert job.status == "done"
    assert job.outcome["notification"] == delivery
    assert job.outcome["exit_code"] == (0 if delivery == "skipped" else 3)
    assert "sensitive" not in repr((job.options, job.events(), job.result))
    if delivery == "skipped":
        opener.open.assert_not_called()
    else:
        assert opener.open.call_args.args[0].full_url == URL
        assert opener.open.call_args.kwargs["timeout"] == 4.5


@pytest.mark.parametrize("fmt,extension", [("json", "json"), ("csv", "csv"), ("text", "txt")])
def test_saved_drift_export_uses_original_job(app, fmt, extension):
    for version in ("1", "2"):
        engine.history.save_snapshot([{"ip":"192.0.2.1", "firmware":version}])
    client = app.test_client()
    response = client.post("/api/jobs", headers=HEADERS, json={"command":"drift",
        "args":["--format", fmt, "--fail-on", "high"]})
    path = "/api/jobs/" + response.json["id"] + "/drift-export"
    assert client.get(path).status_code == 401
    result = client.get(path, headers=HEADERS)
    assert result.status_code == 200 and result.cache_control.no_store
    assert result.headers["Content-Disposition"].endswith('.' + extension + '"')
    assert b"192.0.2.1" in result.data and b"[+] Baseline" not in result.data
    if fmt == "json":
        assert result.json["worst"] == "high"
    elif fmt == "csv":
        assert result.data.startswith(b"severity,kind,ip,summary")
    engine.history.save_snapshot([])
    assert result.data == client.get(path, headers=HEADERS).data
    assert len(app.config["OT_MANAGER"].jobs()) == 1
