import json

import pytest

from ot_recon.core import assets, history


def saved(tmp_path, name, *hosts):
    path = tmp_path / (name + ".json")
    path.write_text(json.dumps({"snapshot_id": name, "hosts": hosts}), encoding="utf-8")
    return path


def test_registry_isolation_replay_and_rollback(tmp_path):
    path = saved(tmp_path, "one", {"ip": "10.0.0.1"})
    snap = history.load_current_snapshot(path)
    with assets.registry("line1") as db:
        run, created = assets.register(db, "line1", path, snap)
        assert created
        assert assets.register(db, "line1", path, snap) == (run, False)
        assert assets.register(db, "line2", path, snap)[1]
    with pytest.raises(ValueError, match="different content"), assets.registry("line1") as db:
        assets.register(db, "line1", path, dict(snap, timestamp="modified"))
    with pytest.raises(ValueError), assets.registry("../line"):
        pass
    with pytest.raises(ValueError), assets.registry("line1") as db:
        assets.register(db, "line1", path, dict(snap, snapshot_id="two"))
        assets.inventory({"hosts": snap["hosts"] * 2})
    with assets.registry("line1") as db:
        assert db.execute("SELECT count(*) FROM runs").fetchone()[0] == 2


DEVICE = {"ip": "10.0.0.1", "serial_number": "001", "vendor": "Acme"}


def test_history_survives_pruning_and_missing_hosts(tmp_path):
    path = saved(tmp_path, "one", DEVICE)
    first = assets.ingest("a", path)["observations"][0]["asset"]
    assert assets.ingest("a", path)["replay"]
    path.unlink()
    assets.ingest("a", saved(tmp_path, "empty"))
    assert assets.inspect("a", "show", first)["status"] == "active"
    assets.ingest("a", saved(tmp_path, "two", dict(DEVICE, firmware="1.2")))
    history = assets.inspect("a", "timeline", first)
    assert len(history["journal"]) == 2
    assert history["timeline"][1]["events"][0]["kind"] == "attribute_available"
    assets.ingest("a", saved(tmp_path, "three", dict(DEVICE, ip="10.0.0.2")))
    assert assets.inspect("a", "conflicts")["pending"][0]["candidates"] == [first]
    assert assets.inspect("b", "list")["assets"] == []
