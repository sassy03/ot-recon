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


def test_decisions_audited_scoped_and_reversible(tmp_path, monkeypatch):
    monkeypatch.setattr(assets.runner, "current_user", lambda: "operator")
    original = assets.ingest("a", saved(tmp_path, "one", DEVICE))["observations"][0]
    first = original["asset"]
    moved = dict(DEVICE, ip="10.0.0.2")
    obs = assets.ingest("a", saved(tmp_path, "two", moved))["observations"][0]["observation"]
    for site, note in (("b", "wrong site"), ("a", " ")):
        with pytest.raises(ValueError):
            assets.decide(site, "confirm", first, obs, note)
    assets.decide("a", "confirm", first, obs, "ticket 123")
    with pytest.raises(ValueError):
        assets.decide("a", "confirm", first, obs, "duplicate")
    result = assets.inspect("a", "timeline", first)
    assert result["timeline"][1]["events"][0]["kind"] == "address_changed"
    assert result["journal"][1]["detail"]["note"] == "ticket 123"
    assert result["journal"][1]["operator"] == "operator"
    assets.decide("a", "unlink", first, obs, "correction")
    other = assets.decide("a", "separate", None, obs, "confirmed different")["id"]
    assert other != first
    assert assets.inspect("a", "show", first)["observations"] == 1
    assert not assets.inspect("a", "conflicts")["pending"]


def test_retire_reappearance(tmp_path):
    first = assets.ingest("a", saved(tmp_path, "one", DEVICE))["observations"][0]["asset"]
    assets.decide("a", "retire", first, note="decommissioned")
    assert assets.inspect("a", "show", first)["status"] == "retired"
    assets.ingest("a", saved(tmp_path, "two", DEVICE))
    timeline = assets.inspect("a", "timeline", first)
    assert timeline["journal"][-1]["kind"] == "reappeared"
    assert timeline["status"] == "active"


def test_timeline_export_escapes_notes_and_evidence(tmp_path):
    from ot_recon import main
    from ot_recon.core import engine, jobs

    path = saved(tmp_path, "one", dict(DEVICE, vendor="<script>"))
    first = assets.ingest("a", path)["observations"][0]["asset"]
    assets.decide("a", "retire", first, note="<img>")
    out = tmp_path / "archive" / "record.html"
    args = main.build_parser().parse_args(
        ["assets", "timeline", "--site", "a", "--id", first, "--out", str(out)])
    result = engine.assets_job(args, jobs.Job("assets"))
    assert result.artifacts[0]["path"] == str(out)
    text = out.read_text(encoding="utf-8")
    assert "&lt;script&gt;" in text and "&lt;img&gt;" in text
    assert result.data["latest"]["digest"] in text
    with pytest.raises(engine.EngineError):
        engine.assets_job(args, jobs.Job("assets"))


def test_archive_replay_and_migrated_copy(tmp_path):
    from tests.test_snapshot_schema import FIXTURES
    original = FIXTURES / "v0.json"
    before = original.read_bytes()
    converted = tmp_path / "converted.json"
    history.migrate_copy(original, converted)
    first = assets.ingest("a", original)
    assert assets.ingest("a", converted) == dict(first, replay=True)
    second = assets.ingest("a", FIXTURES / "v1.json")
    pending = second["observations"][0]
    assert pending["reason"] == "insufficient_identity"
    identifier = first["observations"][0]["asset"]
    assets.decide("a", "confirm", identifier, pending["observation"], "checked label")
    linked = assets.inspect("a", "timeline", identifier)
    assert linked["timeline"][1]["events"] == [
        {"kind": "attribute_changed", "field": "firmware", "before": "1.0", "after": "2.0"}]
    assert linked["latest"]["evidence"]["identity_evidence"]["firmware"][0]["count"] == 2
    assert original.read_bytes() == before


def test_duplicate_identifier_and_single_link_per_run(tmp_path):
    source = saved(tmp_path, "one", DEVICE, dict(DEVICE, ip="10.0.0.2"))
    a, b = assets.ingest("a", source)["observations"]
    assert not a["asset"] and not b["asset"]
    number = assets.decide("a", "separate", observation=a["observation"], note="first")["id"]
    with pytest.raises(ValueError, match="within this snapshot"):
        assets.decide("a", "confirm", number, b["observation"], "duplicate")
    assert assets.inspect("a", "conflicts")["pending"] == [b]
    assert assets.ingest("b", source)["site"] == "b"
    with pytest.raises(ValueError):
        assets.decide("a", "separate", observation=assets.inspect("b", "conflicts")["pending"][0]
                      ["observation"], note="other site")
    assert len(assets.inspect("a", "list")["assets"]) == 1


def test_import_and_decisions_are_atomic(tmp_path, monkeypatch):
    path = saved(tmp_path, "one", DEVICE)
    with monkeypatch.context() as m:
        def interrupt(*args, **kwargs):
            raise OSError("journal unavailable")
        m.setattr(assets, "record", interrupt)
        with pytest.raises(OSError):
            assets.ingest("line", path)
    assert not assets.inspect("line", "list")["assets"]
    assert assets.ingest("line", path)["replay"] is False


def test_conflict_and_evidence_do_not_change_original_observations(tmp_path):
    one = assets.ingest("a", saved(tmp_path, "one", DEVICE))["observations"][0]
    disputed = dict(DEVICE, identity_conflicts={"serial_number": ["001", "002"]})
    two = assets.ingest("a", saved(tmp_path, "two", disputed))["observations"][0]
    assert two["reason"] == "conflicting_evidence"
    assert assets.inspect("a", "show", one["asset"])["latest"] == one
    assert assets.inspect("a", "conflicts")["pending"][0]["evidence"] == {
        k: v for k, v in disputed.items() if k != "ip"}


def test_late_confirmation_and_unlink_preserve_retirement(tmp_path):
    original = assets.ingest("a", saved(tmp_path, "first", DEVICE))["observations"][0]["asset"]
    moved = dict(DEVICE, ip="10.0.0.2")
    prior = assets.ingest("a", saved(tmp_path, "second", moved))["observations"][0]
    assets.decide("a", "retire", original, note="decommissioned")
    assets.decide("a", "confirm", original, prior["observation"], "earlier move")
    assert assets.inspect("a", "show", original)["status"] == "retired"
    recent = assets.ingest("a", saved(tmp_path, "third", moved))["observations"][0]
    assert assets.inspect("a", "show", original)["status"] == "active"
    assets.decide("a", "unlink", original, recent["observation"], "incorrect association")
    assert assets.inspect("a", "show", original)["status"] == "retired"


def test_cancellation_before_import_commit_rolls_back_every_table(tmp_path):
    from ot_recon.core.jobs import JobCancelled

    calls = []
    def check():
        calls.append(1)
        if len(calls) == 2:
            raise JobCancelled()

    path = saved(tmp_path, "one", DEVICE)
    with pytest.raises(JobCancelled):
        assets.ingest("a", path, check=check)
    with assets.registry("a") as db:
        for table in ("runs", "assets", "observations", "assessments", "archives", "journal"):
            assert db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 0
