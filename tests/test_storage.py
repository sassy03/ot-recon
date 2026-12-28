"""Offline execution ownership, publication failure and recovery checks."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from types import SimpleNamespace
from uuid import uuid4

import pytest

from ot_recon.core import engine, history, jobs, scanner, storage
from ot_recon.core.job_history import JobHistory


def operate(operation="status", backup_id=None):
    args = SimpleNamespace(operation=operation, backup_id=backup_id)
    return engine.storage_job(args, jobs.Job("storage")).data


def test_root_lease_excludes_another_process_and_cli():
    root = engine.OUTPUT_DIR
    job = jobs.Job("storage")
    with closing(JobHistory(root).claim(job)) as lease:
        job._lease = lease
        with pytest.raises(engine.EngineError, match="already running"):
            operate()
        child = """from ot_recon.core.job_history import JobHistory
from pathlib import Path
import sys
assert JobHistory(Path(sys.argv[1])).lease() is None
"""
        subprocess.run([sys.executable, "-c", child, str(root)], check=True, timeout=20)
        assert engine.storage_job(SimpleNamespace(operation="status", backup_id=None), job).data["sessions"] == []
    assert operate()["free_bytes"] > 0


def test_cancellation_keeps_original_and_releases_root():
    old = scanner.SCAN_XML
    old.write_text("previous")
    job = jobs.Job("scan")
    with pytest.raises(jobs.JobCancelled):
        with engine._execution(SimpleNamespace(), job):
            with pytest.raises(engine.EngineError, match="already running"):
                operate("recover")
            xml = storage.scratch(old)
            xml.write_text("current")
            scanner.clear_artifacts()
            assert not xml.exists() and old.read_text() == "previous"
            xml.write_text("again")
            with storage.output(old, replace=True) as stream:
                stream.write("unfinished")
                assert old.read_text() == "previous"
                job.cancel()
    assert not xml.parent.exists() and old.read_text() == "previous"
    assert storage.workspace() is None and not operate()["sessions"]
    assert not list(old.parent.glob("*.part"))


def test_failed_snapshot_never_prunes_or_exposes_partial_file(monkeypatch):
    saved = history.save_snapshot([])

    def fail(fd):
        assert list(saved.parent.glob("*.json")) == [saved]
        raise OSError("disk full")

    monkeypatch.setattr(storage.os, "fsync", fail)
    with pytest.raises(OSError, match="disk full"):
        history.save_snapshot([], keep=1)
    assert list(saved.parent.iterdir()) == [saved]


def test_sibling_race_rolls_back_only_owned_files(tmp_path, monkeypatch):
    first, second = tmp_path / "a", tmp_path / "b"
    publish = storage._publish

    def race(stage, path, replace):
        if path == second:
            path.write_text("other")
        publish(stage, path, replace)

    monkeypatch.setattr(storage, "_publish", race)
    with pytest.raises(FileExistsError):
        with storage.publish(first, second) as streams:
            for stream in streams:
                stream.write("complete")
    assert not first.exists() and not list(tmp_path.glob("*.part")) and second.read_text() == "other"


@pytest.mark.parametrize("skip", [True, False])
def test_failed_export_preserves_observations(monkeypatch, skip):
    def fail(*args, **kwargs):
        raise OSError("broken exporter")

    monkeypatch.setattr(engine, "export_csv", fail)
    job = jobs.Job("passive")

    def work(args, job):
        engine._export_inventory([], {}, "all", args, job=job)

    with pytest.raises(engine.EngineError, match="broken exporter"):
        engine.run_indexed(work, SimpleNamespace(no_history=skip), job)
    assert [a["kind"] for a in job.artifacts] == (["json"] if skip else ["snapshot", "json"])
    assert all(Path(a["path"]).exists() for a in job.artifacts)
    assert (engine.OUTPUT_DIR / ".artifacts.sqlite3").exists()


def test_recover_only_owned_stages_and_scratch():
    root = engine.OUTPUT_DIR
    key = uuid4().hex
    run = root / ".runs" / key
    run.mkdir(parents=True)
    (run / ".ot-recon-run").write_text(key)
    (run / "scan.xml").touch()
    (run / ".report-pair").write_text(json.dumps(["a.html", "a.executive.html"]))
    published = root / "a.html"
    published.touch()
    unknown = run / "operator.txt"
    unknown.touch()
    stage = root / f".ot-{key}-{uuid4().hex}.part"
    stage.touch()
    unrelated = root / f".ot-{uuid4().hex}-{uuid4().hex}.part"
    unrelated.touch()
    assert operate()["sessions"][0]["staged_files"] == 1 and stage.exists()
    row = operate("recover")["sessions"][0]
    assert row["check_reports"] == ["a.html", "a.executive.html"]
    assert not row["cleaned"] and published.exists()
    assert unknown.exists() and unrelated.exists() and not stage.exists()
    unknown.unlink()
    assert operate("recover")["sessions"][0]["cleaned"]
    assert not operate("recover")["sessions"]


def test_database_restore_is_isolated_and_detects_damage():
    root = engine.OUTPUT_DIR
    site = root / "sites" / ("a" * 64) / "reviews.sqlite3"
    site.parent.mkdir(parents=True)
    for path in (site, root / "assets.sqlite3"):
        with closing(sqlite3.connect(path)) as db:
            db.execute("CREATE TABLE observations(value)")
    key = operate("backup")["backup_id"]
    assert key in operate()["backups"]
    site.write_bytes(b"live")
    assert operate("verify", key)["verified"] and site.read_bytes() == b"live"
    backup = root / "backups" / key / "assets.sqlite3"
    backup.write_bytes(b"damaged")
    with pytest.raises(engine.EngineError, match="digest mismatch"):
        operate("verify", key)
    with pytest.raises(engine.EngineError, match="backup-id"):
        operate("verify", "../outside")
    assert list((root / "backups").iterdir()) == [backup.parent]


def test_process_death_during_pair_publication():
    root = engine.OUTPUT_DIR
    child = """import os, sys
from pathlib import Path
from ot_recon.core import jobs, storage
from ot_recon.core.job_history import JobHistory
root = Path(sys.argv[1])
lease = JobHistory(root).lease()
assert lease is not None
with storage.session(root, jobs.Job("report")):
    with storage.publish(root / "full.html", root / "brief.html") as streams:
        streams[0].write("partial")
        streams[0].flush()
        os._exit(17)
"""
    result = subprocess.run([sys.executable, "-c", child, str(root)], timeout=20)
    assert result.returncode == 17
    row, = operate()["sessions"]
    assert row["staged_files"] == 2 and row["check_reports"] == ["full.html", "brief.html"]
    assert not list(root.glob("*.html"))
    assert operate("recover")["sessions"][0]["cleaned"]
    assert not list(root.glob("*.part"))


def test_cli_status(monkeypatch, capsys):
    from ot_recon import main
    monkeypatch.setattr(sys, "argv", ["ot-recon", "storage"])
    main.main()
    assert json.loads(capsys.readouterr().out)["operation"] == "status"
