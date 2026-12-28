"""Archived envelope compatibility and review identity regressions."""

import hashlib
import json
import sqlite3
import sys
from copy import deepcopy
from pathlib import Path

import pytest

from ot_recon import main
from ot_recon.core import engine, history, jobs, reviews


FIXTURES = Path(__file__).parent / "fixtures" / "snapshots"


@pytest.mark.parametrize("version", [0, 1, 2])
def test_migrations_preserve_source_evidence_and_extensions(version, tmp_path):
    source = FIXTURES / f"v{version}.json"
    original = source.read_bytes()
    raw = history.load_snapshot(source)
    before = deepcopy(raw)
    assert raw["schema_version"] == version
    upgraded = history.migrate_snapshot(raw)
    assert raw == before
    assert upgraded["schema_version"] == history.SCHEMA_VERSION == 3
    assert upgraded["snapshot_id"] == raw.get("snapshot_id") and upgraded["host_count"] == 1
    assert upgraded["communication_count"] is None
    assert history.migrate_snapshot(upgraded) == upgraded
    assert history.load_current_snapshot(source) == upgraded
    for key, value in before.items():
        if key != "schema_version":
            assert upgraded[key] == value
    target = tmp_path / "new" / "copy.json"
    history.migrate_copy(source, target)
    assert history.load_snapshot(target) == upgraded
    with pytest.raises(FileExistsError):
        history.migrate_copy(source, target)
    assert source.read_bytes() == original


@pytest.mark.parametrize("version", [True, False, -1, "1", None, 1.0, 4, 999])
def test_unsupported_versions_never_write_a_destination(tmp_path, version):
    path = tmp_path / "source.json"
    path.write_text(json.dumps({"schema_version": version, "hosts": []}))
    target = tmp_path / "copy.json"
    with pytest.raises(history.SnapshotError, match="schema"):
        history.migrate_copy(path, target)
    assert not target.exists()


@pytest.mark.parametrize("fields", [{"snapshot_id": ""}, {"host_count": 0},
                                    {"host_count": True}, {"hosts": [None]}, {"scan": []}])
def test_invalid_current_envelopes_are_not_silently_repaired(fields):
    good = {"hosts": [{}], "schema_version": 2, "host_count": 1, "snapshot_id": "abc"}
    with pytest.raises(history.SnapshotError):
        history.migrate_snapshot({**good, **fields})


def test_explicit_v1_id_and_legacy_approval_survive_upgrade(tmp_path):
    # Reproduce the previous release's canonical JSON and event ID independently.
    def digest(value):
        return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    old = history.load_snapshot(FIXTURES / "v0.json")
    latest = history.load_snapshot(FIXTURES / "v1.json")
    # A newly recognized serial change sorts before the previously acknowledged
    # firmware event. The old event must retain its ordinal and identity.
    old["hosts"].append({"ip": "10.0.0.0", "serial_number": "001"})
    latest["hosts"].insert(0, {"ip": "10.0.0.0", "serial_number": "002"})
    latest["snapshot_id"] = "stable-run-id"
    approval = {"action": "approve", "digest": digest(old)}
    event = {"ip": "10.0.0.1", "kind": "firmware_change", "severity": "high",
             "summary": "firmware changed 1.0 -> 2.0"}
    comparison = digest(["line1", digest(old), "stable-run-id", latest["scan"], latest["hosts"]])
    event_id = digest([comparison, 0, event])[:24]
    ack = {"action": "ack", "event_id": event_id, "operator": "prior"}
    db = sqlite3.connect(reviews.DATABASE)
    try:
        with db:
            db.execute("CREATE TABLE baselines (name TEXT PRIMARY KEY, digest TEXT, snapshot TEXT)")
            db.execute("CREATE TABLE journal (id INTEGER PRIMARY KEY, name TEXT, entry TEXT)")
            db.execute("INSERT INTO baselines VALUES (?, ?, ?)", ("line1", digest(old), json.dumps(old)))
            db.executemany("INSERT INTO journal(name, entry) VALUES (?, ?)",
                           [("line1", json.dumps(item)) for item in (approval, ack)])
        diff, _ = reviews.compare("approved:line1", history.migrate_snapshot(latest))
        added, actual = diff["reviewed_drift"]["events"]
        assert added["acknowledgement"] is None
        assert actual["event_id"] == event_id
        assert actual["acknowledgement"]["operator"] == "prior"
        assert db.execute("SELECT snapshot FROM baselines").fetchone()[0] == json.dumps(old)
    finally:
        db.close()


def test_migration_through_cli_is_exclusive(tmp_path, monkeypatch, capsys):
    out = tmp_path / "converted.json"
    source = FIXTURES / "v0.json"
    monkeypatch.setattr(sys, "argv", ["ot-recon", "history", "--migrate", str(source), "--out", str(out)])
    main.main()
    assert "Migrated schema 0 to 3" in capsys.readouterr().out
    assert history.load_snapshot(out) == history.load_current_snapshot(source)
    original = out.read_bytes()
    with pytest.raises(SystemExit) as exc:
        main.main()
    assert exc.value.code == 2
    assert out.read_bytes() == original


@pytest.mark.parametrize("argv", [["--migrate", "old.json"], ["--out", "copy.json"]])
def test_history_requires_both_migration_paths(argv):
    args = main.build_parser().parse_args(["history", *argv])
    with pytest.raises(engine.EngineError, match="together"):
        engine.history_job(args, jobs.Job("history"))


def test_future_file_does_not_hide_readable_history():
    good = history.save_snapshot([])
    future = good.with_name("future.json")
    future.write_text('{"schema_version": 99, "hosts": []}')
    args = main.build_parser().parse_args(["history"])
    result = engine.history_job(args, jobs.Job("history"))
    assert result.data["total"] == 2
    assert [row["path"] for row in result.data["snapshots"]] == [str(good)]
    assert result.data["errors"][0]["path"] == str(future)
    args = main.build_parser().parse_args(["report", "--snapshot", str(future)])
    with pytest.raises(engine.EngineError, match="Unsupported snapshot schema"):
        engine.report_job(args, jobs.Job("report"))
