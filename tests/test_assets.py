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
