"""Offline snapshots and browser projections only."""
import json
import sys

import pytest

from ot_recon import main
from ot_recon.core import artifacts, engine, history, topology


@pytest.fixture
def recorded():
    row = dict(src="192.0.2.1", dst="192.0.2.2", section=0, interface=0, port=502,
               transport="tcp", packets=4, timed_packets=0, first_seen=None, last_seen=None,
               extension="private row")
    flows = [row, dict(row, interface=1), dict(row, src=row["dst"], dst=row["src"])]
    communications = dict(version=1, selection="service_destination", flows=flows, packets=12)
    meta = dict(mode="passive", target="private path", passive=dict(
        communications=communications, protocols={"Modbus": 1}, quality={"warnings": ["Short capture"]}))
    return history.save_snapshot([
        dict(ip=row["src"], vendor="</script><img src=x>", serial_number="private serial"),
        dict(ip=row["src"], vendor="Conflicting"), dict(ip="192.0.2.9", vendor="Unrelated")
    ], meta=meta)


def test_standalone_export_and_artifact_registration(recorded, monkeypatch):
    original = recorded.read_bytes()
    target = engine.OUTPUT_DIR / "topology.html"
    monkeypatch.setattr(sys, "argv", ["ot-recon", "history", "--topology", recorded.stem, "--out", str(target)])
    main.main()
    html = target.read_text(encoding="utf-8")
    assert '<script src=' not in html and '<img src=x>' not in html
    assert all(s not in html for s in ("private serial", "private path", "private row", "Unrelated"))
    data = json.loads(html.split('id="evidence">')[1].split('</script>')[0])
    assert data == topology.project(history.load_current_snapshot(recorded), recorded.name)
    assert data["warnings"] == ["Short capture"]
    assert data["protocol_hosts"] == {"Modbus": 1}
    assert "communicationStats" in html
    assert len(data["inventory"]["192.0.2.1"]) == 2
    assert "192.0.2.2" not in data["inventory"]
    assert len(data["communications"]["flows"]) == 3
    artifact, = artifacts.listing(engine.OUTPUT_DIR)
    assert artifact["source_path"] == str(recorded) and artifact["sha256"]
    with pytest.raises(SystemExit):
        main.main()
    assert target.read_text(encoding="utf-8") == html and recorded.read_bytes() == original


@pytest.mark.parametrize("extra", [[], ["--communications", "another"], ["--migrate", "another"]])
def test_export_requires_distinct_output(recorded, tmp_path, monkeypatch, extra):
    path = tmp_path / "copy.html"
    flags = extra + ["--out", str(path)] if extra else []
    monkeypatch.setattr(sys, "argv", ["ot-recon", "history", "--topology", str(recorded), *flags])
    with pytest.raises(SystemExit):
        main.main()
    assert not path.exists()


def test_empty_and_missing_evidence_are_distinct(tmp_path):
    legacy = history.migrate_snapshot({"hosts": [], "scan": {"mode": "passive"}})
    assert topology.project(legacy, "old")["communications"] is None
    with pytest.raises(ValueError, match="no recorded"):
        topology.export(legacy, "old", tmp_path / "old.html")
    data = dict(version=1, selection="service_destination", flows=[], packets=0)
    empty = history.migrate_snapshot({"hosts": [], "scan": {"mode": "passive", "passive": {"communications": data}}})
    assert topology.export(empty, "empty", tmp_path / "empty.html") == 0
    with pytest.raises(ValueError, match="html"):
        topology.export(empty, "empty", tmp_path / "empty.json")


def test_dashboard_requires_token_and_managed_source(recorded):
    pytest.importorskip("flask")
    from ot_recon.webapp.api import create_app
    client = create_app("test").test_client()
    auth = {"X-OT-Token": "test"}
    url = "/api/dashboard/topology"
    assert client.get(url).status_code == 401
    assert client.get(url, headers=auth, query_string={"name": str(recorded)}).status_code == 404
    response = client.get(url, headers=auth, query_string={"name": recorded.name})
    assert response.cache_control.no_store
    assert response.json == topology.project(history.load_current_snapshot(recorded), recorded.name)
    recorded.write_text("{}")
    assert client.get(url, headers=auth, query_string={"name": recorded.name}).status_code == 422


@pytest.mark.parametrize("value", [None, [], {"x": True}, {"x": -1}, {"x": "2"}, {" ": 1}])
def test_protocol_labels_do_not_fall_back_to_service_ports(recorded, value):
    snap = history.load_current_snapshot(recorded)
    snap["scan"]["passive"]["protocols"] = value
    data = topology.project(snap, recorded.name)
    assert data["protocol_hosts"] is None
    assert len(data["communications"]["flows"]) == 3


def test_protocol_labels_shared_with_cli_and_escaped(recorded, tmp_path, monkeypatch, capsys):
    snap = history.load_current_snapshot(recorded)
    counts = {"</script><img src=x>": 1, "Modbus": 1}
    snap["scan"]["passive"]["protocols"] = counts
    recorded.write_text(json.dumps(snap))
    capsys.readouterr()
    monkeypatch.setattr(sys, "argv", ["ot-recon", "history", "--communications", str(recorded)])
    main.main()
    assert json.loads(capsys.readouterr().out)["protocol_hosts"] == counts
    target = tmp_path / "offline.html"
    topology.export(snap, recorded.name, target)
    assert "<img src=x>" not in target.read_text(encoding="utf-8")
