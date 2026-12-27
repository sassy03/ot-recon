"""Report selection and evidence tests use only temporary local history."""

from types import SimpleNamespace

import pytest

from ot_recon.core import engine, history, jobs, report_context


def scan(day, **overrides):
    return dict({"mode": "active", "target": "10.0.0.1", "site": "line",
                 "profile": {"name": "safe"}, "tcp_ports": "102", "udp_scanned": False,
                 "finished": f"2026-01-{day:02d}T10:00:00+05:30"}, **overrides)


def saved(day, hosts=None, **overrides):
    return history.save_snapshot(hosts if hosts is not None else [{"ip": "10.0.0.1"}],
                                 meta=scan(day, **overrides))


def render(path, **kwargs):
    args = SimpleNamespace(**dict(dict(snapshot=str(path), out=None, baseline=None, no_diff=False), **kwargs))
    result = engine.report_job(args, jobs.Job("report"))
    return (engine.OUTPUT_DIR / result.data["path"]).read_text(encoding="utf-8")


@pytest.mark.parametrize("change", [
    dict(target="10.0.0.2"), dict(site="other"), dict(profile={"name": "fast"}),
    dict(mode="passive"), dict(excluded=["10.0.0.2"]), dict(tcp_ports="80,102"),
    dict(assessment={"policy": "new"}),
])
def test_automatic_skips_mismatched_and_later_assessments(change):
    newest = saved(2)
    saved(1)
    saved(3, **change)
    current = saved(4)
    saved(5)
    (current.parent / "bad.json").write_text("{", encoding="utf-8")
    html = render(current)
    assert "Automatic baseline " + newest.name in html
    assert "Skipped 1 unreadable" in html


def test_passive_scope_and_time():
    source = saved(1, mode="passive", target="a.pcap")
    saved(2, mode="passive", target="b.pcap", finished="2026-01-03T06:00:00Z")
    latest = saved(3, mode="passive", target="c.pcap")
    html = render(latest)
    assert "Automatic baseline " + source.name in html
    assert "Passive capture silence" in html


def test_no_baseline_and_explicit_controls(tmp_path):
    other = saved(1, target="10.0.0.2")
    selected = saved(2)
    assert "No comparable earlier assessment" in render(selected)
    assert "section-changes" not in render(selected, no_diff=True)
    html = render(selected, baseline=str(other))
    assert "Explicit baseline" in html and "Scope may differ" in html
    external = tmp_path / selected.name
    external.write_bytes(selected.read_bytes())
    assert "External snapshot" in render(external)


def test_legacy_requires_overlap():
    history.save_snapshot([{"ip": "a"}])
    new = history.save_snapshot([{"ip": "b"}])
    assert "No comparable" in render(new)
    assert "Legacy comparison" in render(history.save_snapshot([{"ip": "a"}]))


def test_live_html_uses_same_selector_before_retention(tmp_path):
    baseline = saved(1)
    saved(2, target="10.0.0.2")
    engine.export_outputs([{"ip": "10.0.0.1"}], scan(3), "html",
                          SimpleNamespace(report_name="live"), keep_snapshots=1, output_dir=tmp_path)
    assert not baseline.exists()
    assert "Automatic baseline " + baseline.name in (tmp_path / "live.html").read_text(encoding="utf-8")
