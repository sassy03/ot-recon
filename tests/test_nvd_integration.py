"""Offline NVD integration through the real config, cache and HTTP boundary."""
import json
import sys
from unittest.mock import Mock

import pytest

from ot_recon.core import config, cve, cve_cache, history, nvd_client


@pytest.fixture
def transport(tmp_path, monkeypatch):
    monkeypatch.setattr(cve_cache, "CVE_CACHE_JSON", tmp_path / "cache.json")
    monkeypatch.setattr(nvd_client, "_pace", Mock())
    http = Mock()
    monkeypatch.setitem(sys.modules, "requests", http)
    response = http.get.return_value
    response.json.return_value = {"vulnerabilities": [{"cve": {
        "id": "CVE-TEST", "descriptions": [{"lang": "en", "value": "Sample Widget"}]
    }}]}
    return http.get


def host():
    return {"ip": "192.0.2.1", "vendor": "Sample", "model": "Widget"}


def test_config_to_header_cache_and_refresh(transport, tmp_path, monkeypatch):
    path = tmp_path / "settings.yml"
    path.write_text("cve: {api_key: file-value, live_lookup: true}")
    monkeypatch.setenv("NVD_API_KEY", "  env-value  ")
    settings = config.load_config(path)["cve"]
    first, second = host(), host()
    fresh, = cve.correlate(first, settings)
    cached, = cve.correlate(second, settings)
    transport.assert_called_once()
    assert transport.call_args.kwargs["headers"] == {"apiKey": "env-value"}
    assert not transport.call_args.kwargs["allow_redirects"]
    assert fresh["retrieval"] == "live" and cached["retrieval"] == "cached"
    assert first["cve_status"]["live"]["added"] == 1
    assert second["cve_status"]["live"]["state"] == "cache_hit"
    legacy = dict(fresh, finding=fresh["finding"].replace("NVD match", "NVD live match"))
    assert history._finding_key(legacy) == history._finding_key(cached)
    assert "env-value" not in json.dumps([first, second, fresh, cached, cve_cache.load_cache()])
    monkeypatch.setenv("NVD_API_KEY", " ")
    cve.correlate(host(), dict(config.load_config(path)["cve"], refresh=True))
    assert transport.call_args.kwargs["headers"] == {"apiKey": "file-value"}


def test_http_error_is_safe(transport, capsys):
    error = RuntimeError("sensitive-header")
    error.response = Mock(status_code=429)
    transport.side_effect = error
    h = host()
    cve.correlate(h, {"live_lookup": True, "api_key": "sensitive-header"}, verbose=True)
    assert "429" in h["cve_status"]["live"]["reason"]
    assert "sensitive-header" not in capsys.readouterr().out + json.dumps(h)
    assert not cve_cache.load_cache()


def test_bad_payload_is_not_cached_as_zero(transport):
    transport.return_value.json.side_effect = [{}, {"vulnerabilities": []}]
    states = []
    for i in range(3):
        h = host()
        assert not cve.correlate(h, {"live_lookup": True})
        states.append(h["cve_status"]["live"]["state"])
    assert states == ["failed", "queried", "cache_hit"]
    assert transport.call_args.kwargs["headers"] == {}


def test_cache_write_error_retains_results(transport, monkeypatch):
    monkeypatch.setattr(cve_cache, "set_cached", Mock(side_effect=PermissionError()))
    h = host()
    result, = cve.correlate(h, {"live_lookup": True})
    assert result["retrieval"] == "live"
    assert h["cve_status"]["live"]["cache_write_failed"]


def test_invalid_cache_is_a_miss(transport):
    cve_cache.save_cache({"sample|widget": {"fetched_at": "bad", "results": [None]}})
    cve.correlate(host(), {"live_lookup": True})
    transport.assert_called_once()


@pytest.mark.parametrize("argv", [["scan", "192.0.2.1"], ["passive", "--pcap", "sample.pcap"]])
def test_refresh_once_per_product_and_report(transport, tmp_path, argv):
    import csv
    from ot_recon.main import build_parser
    from ot_recon.core import coverage, engine, exporter, report_html

    args = build_parser().parse_args(argv + ["--cve-refresh"])
    if args.command == "passive":
        method = report_html._section_methodology({"mode": "passive", "cve_live": True})
        assert "Capture analysis with NVD enabled" in method
        assert "Offline capture analysis" not in method
    settings = engine._cve_config({"cve": {"live_lookup": False}}, args)
    cve_cache.set_cached("Sample", "Widget", [])
    hosts = [host(), dict(host(), ip="192.0.2.2")]
    for h in hosts:
        h["risks"] = cve.correlate(h, settings)
    transport.assert_called_once()
    assert "1 live, 1 cached" in coverage.nvd_summary(hosts)
    for h, label in zip(hosts, ("Live NVD", "Cached NVD")):
        assert label in report_html._render_host(h)
        assert label in report_html._render_finding(h["risks"][0])
    exporter.export_csv(hosts, tmp_path / "results.csv")
    with (tmp_path / "results.csv").open() as f:
        rows = list(csv.DictReader(f))
    assert [r["cve_retrieval"] for r in rows] == ["live", "cached"]
    assert json.loads(rows[1]["cve_status"])["live"]["state"] == "cache_hit"


def test_module_and_host_report_separate_outcomes(transport):
    from ot_recon.core import coverage
    h = dict(host(), chassis_modules=[{"slot": 2, "model": "Widget Pro"}])
    cve_cache.set_cached("Sample", "Widget", [])
    transport.side_effect = TimeoutError()
    cve.correlate(h, {"live_lookup": True})
    assert "1 cached, 1 failed" in coverage.nvd_summary([h])
    assert any("Slot 2 / Live NVD failed" in line for line in coverage.cve_lines(h))
