"""Playback of synthetic recorded observations only."""
import json
import sys

import pytest

from ot_recon import main
from ot_recon.core import history, jobs, playback


def row(port=502, n=2, src="192.0.2.1", dst="192.0.2.2", transport="tcp"):
    return dict(src=src, dst=dst, transport=transport, port=port, packets=n, timed_packets=n,
                first_seen="2026-01-01T00:00:00.000000+00:00", last_seen="2026-01-01T00:00:00.000000+00:00",
                section=0, interface=0)


def recording(day, *rows, site="line", scope=None, ports="v1", digest=None, quality=None, **options):
    stats = dict(first_seen=f"2026-01-{day:02d}T00:00:00Z", last_seen=f"2026-01-{day:02d}T01:00:00Z",
                 interfaces=1, sections=1, warnings=[])
    stats.update(quality or {})
    data = dict(version=1, selection="service_destination", flows=list(rows), packets=sum(r["packets"] for r in rows))
    scan = dict(mode="passive", site=site, scope=scope, target=f"file-{day}.pcap",
                assessment={"knowledge": {"ports.yaml": {"sha256": ports}}},
                capture_digest={"sha256": digest or str(day)}, passive=dict(quality=stats, communications=data))
    scan.update(options)
    return history.save_snapshot([], meta=scan)


def test_ordered_changes_reference_exact_evidence():
    latest = recording(3, row(n=7), row(443), row(502, transport="udp"))
    recording(1, row(80))
    prior = recording(2, row(), row(443), row(src="192.0.2.2", dst="192.0.2.1"))
    recording(4, row())
    recording(2, row(), site="other")
    frames = playback.build(latest, limit=2)["frames"]
    assert [r["snapshot"] for r in frames] == [prior.name, latest.name]
    assert frames[0]["comparison"] is None
    diff = frames[1]["comparison"]
    assert diff["status"] == "comparable"
    assert diff["counts"] == dict(newly_observed=1, not_observed=1, count_changed=1, unchanged=1)
    changes = {c["kind"]: (c["before"], c["after"]) for c in diff["changes"]}
    assert changes == dict(newly_observed=(None,2), not_observed=(2,None), count_changed=(0,0))


def test_capture_clock_uses_offsets_and_nanoseconds():
    earlier = recording(1, row(), quality=dict(last_seen="2026-01-01T02:00:00.000000001+01:00"))
    latest = recording(2, quality=dict(first_seen="2026-01-01T01:00:00.000000002Z",
                                      last_seen="2026-01-01T01:00:00.000000003Z"))
    data = playback.build(latest)
    assert data["frames"][0]["snapshot"] == earlier.name
    assert data["frames"][1]["comparison"]["counts"]["not_observed"] == 1
    with pytest.raises(ValueError, match="earlier"):
        playback.build(earlier, against=latest)


@pytest.mark.parametrize("change", [
    {"site":"other"}, {"scope":{"allowed":["192.0.2.0/24"]}}, {"ports":"changed"},
    {"quality":{"interfaces":2}}, {"quality":{"sections":2}}, {"quality":{"interfaces":None}},
])
def test_no_false_changes_for_incompatible_recordings(change):
    earlier = recording(1, row())
    latest = recording(2, row(80), **change)
    diff = playback.build(latest, against=earlier)["frames"][1]["comparison"]
    assert diff["status"] == "withheld" and diff["counts"] is None and diff["changes"] == []
    assert diff["limitations"]


def test_repeats_excluded_and_explicit_repeats_refused(tmp_path):
    first = recording(1, row(), digest="same")
    latest = recording(2, row(), digest="same")
    with pytest.raises(ValueError, match="distinct"):
        playback.build(latest, against=first)
    with pytest.raises(ValueError, match="No comparable"):
        playback.build(latest)
    external = tmp_path / "another.json"
    external.write_bytes(latest.read_bytes())
    with pytest.raises(ValueError, match="managed"):
        playback.build(external)


def test_confidence_limitations_and_unknown_silence():
    earlier = recording(1, row(), quality={"warnings":["Incomplete final records"]})
    latest = recording(2, quality={"first_seen":"2026-01-01T00:30:00Z"})
    diff = playback.build(latest)["frames"][1]["comparison"]
    assert diff["status"] == "limited"
    assert "overlap" in str(diff["limitations"]) and "Incomplete" in str(diff["limitations"])
    assert diff["counts"]["not_observed"] == 1
    unknown = history.save_snapshot([], meta={"mode":"passive"})
    with pytest.raises(ValueError, match="unavailable"):
        playback.build(unknown, against=earlier)


def test_time_fallback_and_row_budget(monkeypatch):
    unknown = dict(first_seen=None, last_seen=None)
    recording(1, row(), quality=unknown, finished="2026-02-01T09:00:00Z")
    latest = recording(2, row(), quality=unknown, finished="2026-02-02T11:00:00Z")
    frame = playback.build(latest)["frames"][-1]
    assert frame["clock"] == "assessment finish" and frame["comparison"]["status"] == "limited"
    monkeypatch.setattr(playback, "MAX_ROWS", 1)
    with pytest.raises(ValueError, match="Reduce"):
        playback.build(latest)
    with pytest.raises(ValueError, match="limit"):
        playback.build(latest, limit=31)


def test_cli_and_safe_standalone(tmp_path, monkeypatch, capsys):
    earlier = recording(1, row(), quality={"warnings":["</script><img src=x>"]})
    latest = recording(2, row(443))
    original = latest.read_bytes()
    capsys.readouterr()
    monkeypatch.setattr(sys, "argv", ["ot-recon","history","--playback",latest.stem,"--against",earlier.stem])
    main.main()
    data = json.loads(capsys.readouterr().out)
    assert data["selection"] == "explicit"
    target = tmp_path / "review.html"
    sys.argv.extend(["--out",str(target)])
    main.main()
    html = target.read_text(encoding="utf-8")
    assert json.loads(html.split('id="evidence">')[1].split('</script>')[0]) == data
    assert "renderPlayback" in html and "<img src=x>" not in html
    assert latest.read_bytes() == original
    with pytest.raises(SystemExit):
        main.main()
    assert target.read_text(encoding="utf-8") == html


def test_dashboard_managed_history_only():
    pytest.importorskip("flask")
    from ot_recon.webapp.api import create_app
    first = recording(1, row())
    latest = recording(2, row(443))
    client = create_app("token").test_client()
    url = "/api/dashboard/playback"
    query = dict(name=latest.name, against=first.name)
    auth = {"X-OT-Token":"token"}
    assert client.get(url,query_string=query).status_code == 401
    response = client.get(url,query_string=query,headers=auth)
    assert response.cache_control.no_store
    assert response.json == playback.build(latest, against=first)
    for name in ("name","against"):
        args = dict(query)
        args[name] = str(first)
        assert client.get(url,query_string=args,headers=auth).status_code == 404
    assert client.get(url,query_string=dict(query, limit="0"),headers=auth).status_code == 422


def test_auto_deduplicates_recordings_and_requires_site_or_same_path():
    first = recording(1, row(), digest="repeat")
    duplicate = recording(2, row(), digest="repeat")
    latest = recording(3, row())
    result = playback.build(latest)
    assert result["skipped"] == 1
    assert [f["snapshot"] for f in result["frames"]] == [duplicate.name, latest.name]
    unverified = recording(4, row(), site=None)
    with pytest.raises(ValueError, match="No comparable"):
        playback.build(unverified)
    other = recording(5, row(), site=None)
    pair = playback.build(other, against=unverified)
    assert pair["frames"][1]["comparison"]["status"] == "limited"
    assert first.exists()


def test_recording_changed_during_selection(monkeypatch):
    first = recording(1, row())
    latest = recording(2, row())
    read = history.load_current_snapshot
    visits = []

    def changed(path):
        snap = read(path)
        if path == first:
            if visits:
                snap["snapshot_id"] = "substituted"
            visits.append(path)
        return snap

    monkeypatch.setattr(history, "load_current_snapshot", changed)
    with pytest.raises(ValueError, match="changed during"):
        playback.build(latest)
