import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from ot_recon import main as main_module
from ot_recon.core import alerting, drift
from tests.test_drift import _host, _snapshot


# --- helpers --------------------------------------------------------------

def _webhook(status=200):
    """A local HTTP endpoint that records the one POST it receives."""

    received = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            received["body"] = json.loads(self.rfile.read(length) or b"{}")
            received["content_type"] = self.headers.get("Content-Type")
            self.send_response(status)
            self.end_headers()

        def log_message(self, *args):
            pass

    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    return httpd, received, f"http://127.0.0.1:{httpd.server_port}/hook"


def _drift_result():
    return drift.analyse(
        {"new_hosts": ["10.0.0.9"], "removed_hosts": [], "host_changes": {}},
        [_host("10.0.0.9", ot_ports=[{"port": 502, "protocol": "Modbus"}])],
    )


# --- payload --------------------------------------------------------------

def test_payload_carries_the_verdict_and_its_context():
    payload = alerting.drift_payload(_drift_result(), baseline_ts="2026-12-01T10:00:00", host_count=7)

    assert payload["tool"] == "ot-recon"
    assert payload["kind"] == "drift"
    assert payload["baseline"] == "2026-12-01T10:00:00"
    assert payload["hosts"] == 7
    assert payload["worst"] == "high"
    assert payload["events"][0]["kind"] == "new_device"
    assert payload["counts"]["high"] == 1


# --- delivery -------------------------------------------------------------

def test_post_json_delivers_customer_json():
    httpd, received, url = _webhook()

    try:
        ok, detail = alerting.post_json(url, {"hello": "plant"})
    finally:
        httpd.shutdown()

    assert (ok, detail) == (True, "HTTP 200")
    assert received["body"] == {"hello": "plant"}
    assert received["content_type"] == "application/json"


def test_post_json_reports_a_server_error_without_raising():
    httpd, _, url = _webhook(status=500)

    try:
        ok, detail = alerting.post_json(url, {})
    finally:
        httpd.shutdown()

    assert ok is False
    assert detail == "HTTP 500 from webhook"


def test_post_json_reports_an_unreachable_endpoint_without_raising():
    ok, detail = alerting.post_json("http://127.0.0.1:1/hook", {}, timeout=2)

    assert ok is False
    assert detail


@pytest.mark.parametrize("url", ["", None, "ftp://example.com/hook", "file:///etc/passwd"])
def test_only_http_urls_are_accepted(url):
    assert alerting.post_json(url, {}) == (False, "webhook URL must be http(s)")


def test_nothing_is_sent_when_there_is_no_drift():
    httpd, received, url = _webhook()

    try:
        sent, detail = alerting.deliver_drift(url, {"events": [], "worst": None})
    finally:
        httpd.shutdown()

    assert (sent, detail) == (False, "no drift events")
    assert received == {}


def test_deliver_drift_posts_the_verdict():
    httpd, received, url = _webhook()

    try:
        sent, detail = alerting.deliver_drift(url, _drift_result(), baseline_ts="old", host_count=1)
    finally:
        httpd.shutdown()

    assert (sent, detail) == (True, "HTTP 200")
    assert received["body"]["worst"] == "high"


# --- CSV sink -------------------------------------------------------------

def test_events_csv_is_worst_first_with_only_the_reported_columns():
    events = [
        {"severity": "info", "kind": "closed_port", "ip": "10.0.0.5", "summary": "closed 80/tcp", "extra": "x"},
        {"severity": "critical", "kind": "new_device", "ip": "10.0.0.9", "summary": "new device"},
    ]

    lines = alerting.events_csv(events).splitlines()

    assert lines[0] == "severity,kind,ip,summary"
    assert lines[1].startswith("critical,new_device,10.0.0.9")
    assert lines[2].startswith("info,closed_port")
    assert "extra" not in alerting.events_csv(events)


# --- CLI ------------------------------------------------------------------

def test_drift_command_posts_to_the_webhook(tmp_path, monkeypatch, capsys):
    old = _snapshot(tmp_path, "old", [_host("10.0.0.5")], "2026-12-01T10:00:00")
    new = _snapshot(tmp_path, "new", [_host("10.0.0.5", firmware="3.10")], "2026-12-13T10:00:00")
    httpd, received, url = _webhook()

    try:
        monkeypatch.setattr(sys, "argv", [
            "ot-recon", "drift", "--baseline", str(old), "--latest", str(new), "--webhook", url,
        ])

        main_module.main()
    finally:
        httpd.shutdown()

    out = capsys.readouterr().out

    assert "[+] Drift webhook delivered (HTTP 200)" in out
    assert received["body"]["baseline"] == "2026-12-01T10:00:00"
    assert received["body"]["worst"] == "high"


def test_drift_webhook_failure_is_loud_but_does_not_change_the_exit_code(tmp_path, monkeypatch, capsys):
    old = _snapshot(tmp_path, "old", [_host("10.0.0.5")], "2026-12-01T10:00:00")
    new = _snapshot(tmp_path, "new", [_host("10.0.0.5", firmware="3.10")], "2026-12-13T10:00:00")

    monkeypatch.setattr(sys, "argv", [
        "ot-recon", "drift", "--baseline", str(old), "--latest", str(new),
        "--webhook", "http://127.0.0.1:1/hook", "--webhook-timeout", "2",
    ])

    main_module.main()

    captured = capsys.readouterr()

    assert "[-] Drift webhook failed:" in captured.err
    assert "[+] Drift webhook delivered" not in captured.out


def test_drift_webhook_failure_still_gates_on_fail_on(tmp_path, monkeypatch, capsys):
    old = _snapshot(tmp_path, "old", [_host("10.0.0.5")], "2026-12-01T10:00:00")
    new = _snapshot(tmp_path, "new", [_host("10.0.0.5", firmware="3.10")], "2026-12-13T10:00:00")

    monkeypatch.setattr(sys, "argv", [
        "ot-recon", "drift", "--baseline", str(old), "--latest", str(new), "--fail-on", "high",
        "--webhook", "http://127.0.0.1:1/hook", "--webhook-timeout", "2",
    ])

    with pytest.raises(SystemExit) as excinfo:
        main_module.main()

    assert excinfo.value.code == 3


def test_drift_command_csv_format(tmp_path, monkeypatch, capsys):
    old = _snapshot(tmp_path, "old", [_host("10.0.0.5")], "2026-12-01T10:00:00")
    new = _snapshot(tmp_path, "new", [_host("10.0.0.5", firmware="3.10")], "2026-12-13T10:00:00")

    monkeypatch.setattr(sys, "argv", [
        "ot-recon", "drift", "--baseline", str(old), "--latest", str(new), "--format", "csv",
    ])

    main_module.main()

    lines = capsys.readouterr().out.strip().splitlines()

    assert lines[0] == "severity,kind,ip,summary"
    assert lines[1].startswith("high,firmware_change,10.0.0.5")


def test_csv_output_stays_clean_when_the_webhook_is_delivered(tmp_path, monkeypatch, capsys):
    old = _snapshot(tmp_path, "old", [_host("10.0.0.5")], "2026-12-01T10:00:00")
    new = _snapshot(tmp_path, "new", [_host("10.0.0.5", firmware="3.10")], "2026-12-13T10:00:00")
    httpd, received, url = _webhook()

    try:
        monkeypatch.setattr(sys, "argv", [
            "ot-recon", "drift", "--baseline", str(old), "--latest", str(new),
            "--format", "csv", "--webhook", url,
        ])

        main_module.main()
    finally:
        httpd.shutdown()

    captured = capsys.readouterr()

    assert all(line.count(",") == 3 for line in captured.out.strip().splitlines())
    assert "[+] Drift webhook delivered" in captured.err
    assert received["body"]["worst"] == "high"


def test_webhook_is_skipped_and_says_so_when_nothing_changed(tmp_path, monkeypatch, capsys):
    old = _snapshot(tmp_path, "old", [_host("10.0.0.5")], "2026-12-01T10:00:00")
    new = _snapshot(tmp_path, "new", [_host("10.0.0.5")], "2026-12-13T10:00:00")

    monkeypatch.setattr(sys, "argv", [
        "ot-recon", "drift", "--baseline", str(old), "--latest", str(new),
        "--webhook", "http://127.0.0.1:1/hook",
    ])

    main_module.main()

    assert "No drift events this run: webhook not sent." in capsys.readouterr().out
