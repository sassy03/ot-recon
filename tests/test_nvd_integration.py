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


@pytest.mark.parametrize("filtered", [False, True])
def test_zero_retained_preserves_page_counts_in_cache(transport, filtered):
    from ot_recon.core import coverage

    rows = [{"cve": {"id": "SAMPLE", "descriptions": [{"lang": "en", "value": "Unrelated"}]}}] if filtered else []
    transport.return_value.json.return_value = {"vulnerabilities": rows, "totalResults": len(rows)}
    for state in ("queried", "cache_hit"):
        sample = host()
        cve.correlate(sample, {"live_lookup": True})
        status = sample["cve_status"]["live"]
        assert status["state"] == state and status["results"] == 0
        assert status["page"] == dict(total=len(rows), received=len(rows), filtered=len(rows))
        lines = " ".join(coverage.cve_lines(sample))
        assert f"{len(rows)} filtered" in lines and "No retained candidates" in lines
        reason = "filtered before correlation" if filtered else "no records for this keyword search"
        view = coverage.build_host_coverage(sample)
        assert any(reason in gap for gap in view["gaps"])
        assert any(c["status"] == "inconclusive" and "NVD" in c["check"] for c in view["checks"])
        assert ("1 fully filtered" if filtered else "1 empty") in coverage.nvd_summary([sample])
    transport.assert_called_once()


def test_partial_response_and_text_only_candidate(transport):
    from ot_recon.core import coverage, report_html

    transport.return_value.json.return_value["totalResults"] = 8
    for _ in range(2):
        sample = host()
        sample["risks"] = cve.correlate(sample, {"live_lookup": True})
        assert sample["risks"][0]["candidate_basis"] == "description_only"
        checks = coverage.build_host_coverage(sample)
        assert any("Received 1 of 8" in gap for gap in checks["gaps"])
        assert any(row["status"] == "inconclusive" and "NVD" in row["check"] for row in checks["checks"])
        rendered = report_html.render_html([sample])
        assert "Description text only" in rendered and "Partial response" in rendered
    transport.assert_called_once()


def test_cache_without_valid_counts_does_not_invent_empty_response(transport):
    from ot_recon.core import coverage

    cache = cve_cache.set_cached("Sample", "Widget", [])
    for metadata in (None, {"received": -1}, {"received": True, "total": 0}):
        cache["sample|widget"]["page"] = metadata
        cve_cache.save_cache(cache)
        sample = host()
        cve.correlate(sample, {"live_lookup": True})
        assert "page" not in sample["cve_status"]["live"]
        assert "Cannot distinguish empty from filtered" in " ".join(coverage.cve_lines(sample))
        assert "1 unknown total" in coverage.nvd_summary([sample])
    transport.assert_not_called()


def test_inconclusive_module_summary_prioritizes_incomplete_pages():
    from ot_recon.core import coverage

    modules = [
        dict(slot=2, live=dict(state="queried", results=0, page=dict(received=1, total=4))),
        dict(slot=3, live=dict(state="cache_hit", results=1, page=dict(received=1, total=None))),
    ]
    sample = dict(host(), cve_status=dict(modules=modules))
    assert "1 partial, 1 unknown total, 0 empty, 0 fully filtered" in coverage.nvd_summary([sample])
    gaps = coverage.build_host_coverage(sample)["gaps"]
    assert any("Slot 2 / Partial NVD response" in g for g in gaps)
    assert any("Slot 3 / NVD response completeness unknown" in g for g in gaps)


def test_retrieval_provenance_frozen_through_expiry(transport, monkeypatch):
    from ot_recon.core import coverage, quality, report_html

    now = 1767225600
    monkeypatch.setattr(cve_cache.time, "time", lambda: now)
    settings = {"live_lookup": True, "cache_ttl_days": 2}

    def lookup(**options):
        sample = host()
        sample["risks"] = cve.correlate(sample, dict(settings, **options))
        sample["coverage"] = coverage.build_host_coverage(sample)
        return sample, sample["cve_status"]["live"]

    _, first = lookup()
    assert first["cache"] == {"decision": "miss", "ttl_days": 2}
    assert first["retrieved_at"] == "2026-01-01T00:00:00+00:00"
    now += 90061
    cached, hit = lookup()
    assert hit["cache"] == dict(decision="hit", ttl_days=2, age_seconds=90061,
                                fetched_at=first["retrieved_at"])
    assert hit["retrieved_at"] == first["retrieved_at"]
    transport.assert_called_once()
    now = 1767225600 + 2 * 86400
    _, expired = lookup()
    assert expired["cache"]["decision"] == "expired"
    assert expired["cache"]["age_seconds"] == 172800
    assert expired["retrieved_at"] == "2026-01-03T00:00:00+00:00"
    assert expired["cache"]["fetched_at"] == first["retrieved_at"]
    _, refreshed = lookup(refresh=True)
    assert refreshed["cache"] == {"ttl_days": 2, "decision": "refresh"}
    assert transport.call_count == 3

    original = "entry age at lookup 1d 01:01:01, TTL 2d, retrieved 2026-01-01 00:00:00 UTC"
    assert original in " ".join(coverage.cve_lines(cached))
    assert original in report_html.render_html([cached])
    view = quality.assess({"scan": {}, "hosts": [cached]})
    assert any(original in c["detail"] for c in view["assets"][0]["checks"])


@pytest.mark.parametrize("stamp", [True, 10**100, -1, "invalid"])
def test_unusable_cache_clocks_and_failed_retrieval(transport, stamp):
    from ot_recon.core import coverage

    cve_cache.save_cache({"sample|widget": {"fetched_at": stamp, "results": []}})
    transport.side_effect = TimeoutError("private")
    sample = host()
    cve.correlate(sample, {"live_lookup": True})
    live = sample["cve_status"]["live"]
    assert live["state"] == "failed" and live["cache"]["decision"] == "invalid"
    assert "retrieved_at" not in live
    lines = " ".join(coverage.cve_lines(sample))
    assert "invalid cache entry" in lines and "private" not in lines


def test_unreadable_cache_and_legacy_reporting(transport):
    from ot_recon.core import coverage

    cve_cache.CVE_CACHE_JSON.write_text("broken")
    sample = host()
    cve.correlate(sample, {"live_lookup": True})
    assert sample["cve_status"]["live"]["cache"]["decision"] == "unreadable"
    legacy = dict(host(), cve_status={"live": {"state": "cache_hit", "results": 0}})
    assert "retrieved" not in " ".join(coverage.cve_lines(legacy))
