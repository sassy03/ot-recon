"""Historical service observations from synthetic, closed captures only."""
from copy import deepcopy
import json
from pathlib import Path
import struct
import sys

import pytest

from ot_recon import main
from ot_recon.core import assets, dispositions, engine, evidence, fleet, history, jobs, passive
from ot_recon.main import build_parser
from tests.test_passive import _tcp_frame, _udp_frame, _write_pcap
from tests.test_pcap import block, enhanced, interface, section


V2 = Path(__file__).parent / "fixtures" / "snapshots" / "v2.json"
SRC, DST = "192.0.2.1", "192.0.2.2"
FRAME = _udp_frame(SRC, DST, 51000, 502, b"private contents")


def assessment(tmp_path, frames=(FRAME, FRAME)):
    source = _write_pcap(tmp_path / "sample.pcap", frames)
    args = build_parser().parse_args(["passive", "--pcap", str(source), "--format", "json"])
    return engine.passive_job(args, jobs.Job("passive"))


def test_committed_evidence_round_trip(tmp_path):
    result = assessment(tmp_path)
    files = {row["kind"]: Path(row["path"]) for row in result.artifacts}
    snap = history.load_current_snapshot(files["snapshot"])
    recorded = snap["scan"]["passive"]["communications"]
    assert snap["communication_count"] == 1 and recorded["packets"] == 2
    assert result.data["scan"]["passive"]["communications"] == recorded
    assert history.load_current_snapshot(files["json"])["scan"]["passive"]["communications"] == recorded
    assert "private contents" not in files["snapshot"].read_text()
    row, = recorded["flows"]
    assert (row["src"], row["dst"], row["port"], row["transport"]) == (SRC, DST, 502, "udp")
    assert row["section"] == row["interface"] == 0 and row["timed_packets"] == 2
    archive = tmp_path / "bundle.zip"
    info = evidence.package(files["snapshot"], archive, tmp_path / "sample.pcap")
    assert evidence.verify(archive, info["sha256"], include_snapshot=True)["snapshot"] == snap
    saved = assets.ingest("line", files["snapshot"])
    with assets.registry("line") as db:
        assert fleet.load(db, "line", saved["run"])[1] == snap
    listing = engine.history_job(build_parser().parse_args(["history"]), jobs.Job("history"))
    assert listing.data["snapshots"][0]["communication_count"] == 1


def test_section_clock_and_unordered_or_untimed_observations(tmp_path):
    t = 1_700_000_000_000_000_001
    path = tmp_path / "multi.pcapng"
    path.write_bytes(section() + interface(resolution=9) + interface(offset=1)
                     + enhanced(t + 1, frame=FRAME) + enhanced(t, frame=FRAME)
                     + block(3, struct.pack("<I", len(FRAME)) + FRAME)
                     + enhanced(0, 1, frame=FRAME) + section() + interface()
                     + block(3, struct.pack("<I", len(FRAME)) + FRAME))
    result = passive.read_capture(path)
    assert len(result["flows"]) == 1 and result["flows"][0]["packets"] == 5
    first, other, untimed = result["communications"]["flows"]
    assert first["packets"] == 3 and first["timed_packets"] == 2
    assert first["first_seen"].endswith(".000000001+00:00")
    assert first["last_seen"].endswith(".000000002+00:00")
    assert other["interface"] == 1 and other["first_seen"] == "1970-01-01T00:00:01.000000+00:00"
    assert untimed["section"] == 1 and untimed["first_seen"] is untimed["last_seen"] is None
    assert untimed["timed_packets"] == 0
    history.save_snapshot([], meta={"mode": "passive", "passive": {"communications": result["communications"]}})


def test_selection_preserves_direction_transport_and_scope(tmp_path):
    frames = [FRAME, _udp_frame(SRC, DST, 52000, 502, b""), _tcp_frame(SRC, DST, 51000, 502, b""),
              _udp_frame(DST, SRC, 51000, 502, b""), _udp_frame(DST, SRC, 502, 52000, b""),
              _udp_frame(SRC, "198.51.100.1", 51000, 502, b""), _udp_frame(SRC, "224.0.0.1", 51000, 502, b"")]
    data = passive.read_capture(_write_pcap(tmp_path / "x", frames), scope=["192.0.2.0/24"])
    rows = data["communications"]["flows"]
    assert [(r["src"], r["dst"], r["transport"], r["packets"]) for r in rows] == [
        (SRC, DST, "udp", 2), (SRC, DST, "tcp", 1), (DST, SRC, "udp", 1)]


def test_empty_evidence_is_distinct_from_unavailable(tmp_path):
    result = assessment(tmp_path, [_udp_frame(DST, SRC, 502, 52000, b"")])
    assert result.data["scan"]["passive"]["communications"]["flows"] == []
    assert history.load_current_snapshot(history.list_snapshots()[0])["communication_count"] == 0
    assert history.load_current_snapshot(history.save_snapshot([], meta={"mode": "active"}))["communication_count"] is None
    assert history.load_current_snapshot(V2)["communication_count"] is None


@pytest.mark.parametrize("change", [
    {"packets": True}, {"packets": 0}, {"timed_packets": 8}, {"section": -1}, {"interface": None},
    {"transport": "other"}, {"src": "invalid"}, {"dst": "::1"}, {"port": 65536}, {"port": False},
    {"first_seen": None}, {"last_seen": "1970-01-01T00:00:00.000000+00:00"},
])
def test_invalid_rows_never_publish_or_prune(tmp_path, change):
    existing = history.save_snapshot([])
    data = passive.read_capture(_write_pcap(tmp_path / "x", [FRAME]))["communications"]
    data["flows"][0].update(change)
    with pytest.raises(history.SnapshotError):
        history.save_snapshot([], meta={"mode": "passive", "passive": {"communications": data}}, keep=1)
    assert history.list_snapshots() == [existing]


@pytest.mark.parametrize("identifier", [None, "stable"])
def test_migration_retains_registrations_and_decisions(tmp_path, identifier):
    raw = dict(history.load_snapshot(V2), snapshot_id=identifier)
    path = tmp_path / "prior.json"
    path.write_text(json.dumps(raw))
    saved = assets.ingest_snapshot("line", path, raw)
    current = history.load_current_snapshot(path)
    assert history.prior_identity(current) == raw
    assert assets.ingest("line", path)["replay"]
    with assets.registry("line") as db:
        assert fleet.load(db, "line", saved["run"])[1] == raw
    finding = dispositions.assessment(raw, path.name)["findings"][0]
    dispositions.record(raw, path.name, dict(id=finding["id"], revision=0, state="confirmed", note="Reviewed"))
    assert dispositions.assessment(current, path.name)["findings"][0]["state"] == "confirmed"
    changed = deepcopy(current)
    changed["hosts"][0]["ip"] = DST
    if identifier:
        with pytest.raises(ValueError, match="different content"):
            assets.ingest_snapshot("line", path, changed)


def test_history_communications_cli(tmp_path, monkeypatch, capsys):
    assessment(tmp_path)
    path, = history.list_snapshots()
    capsys.readouterr()
    monkeypatch.setattr(sys, "argv", ["ot-recon", "history", "--communications", path.stem])
    main.main()
    payload = json.loads(capsys.readouterr().out)
    assert payload["communication_count"] == 1
    assert payload["communications"]["flows"][0]["dst"] == DST
    sys.argv[-1] = str(V2)
    main.main()
    assert json.loads(capsys.readouterr().out)["communications"] is None
    sys.argv.extend(["--out", "forbidden"])
    with pytest.raises(SystemExit):
        main.main()
    assert capsys.readouterr().out == ""


def test_web_inventory_projects_only_validated_fields(tmp_path):
    pytest.importorskip("flask")
    from ot_recon.webapp.api import create_app
    assessment(tmp_path)
    path, = history.list_snapshots()
    raw = history.load_snapshot(path)
    data = raw["scan"]["passive"]["communications"]
    data["flows"][0]["private_extension"] = "secret"
    path.write_text(json.dumps(raw))
    client = create_app("test").test_client()
    url = "/api/dashboard/inventory?name=" + path.name
    assert client.get(url).status_code == 401
    response = client.get(url, headers={"X-OT-Token": "test"})
    assert response.cache_control.no_store and response.json["communications"]["packets"] == 2
    assert "private_extension" not in response.json["communications"]["flows"][0]
    data["flows"].append(data["flows"][0])
    path.write_text(json.dumps(raw))
    assert client.get(url, headers={"X-OT-Token": "test"}).status_code == 422
