"""Offline contracts shared by console and background jobs."""
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

import pytest

from ot_recon import main
from ot_recon.core import engine, exporter, jobs
from tests.test_passive import _enip_list_identity, _udp_frame, _write_pcap


def test_parser_does_not_import_optional_packages():
    script = """
import sys

class BlockExtras:
    def find_spec(self, fullname, *args):
        if fullname.split('.')[0] in {'flask', 'gooey', 'wx', 'pycomm3', 'requests'}:
            raise AssertionError(fullname)

sys.meta_path.insert(0, BlockExtras())
from ot_recon.main import build_parser
build_parser().parse_args(['history'])
"""
    subprocess.run([sys.executable, "-c", script], check=True, timeout=30,
                   cwd=Path(__file__).resolve().parents[1])


@pytest.fixture
def passive_args(tmp_path, monkeypatch):
    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2025, 1, 10, 12, tzinfo=tz)

    monkeypatch.setattr(engine, "datetime", Clock)
    monkeypatch.setattr(exporter, "_now_iso", lambda: "2025-01-10T12:00:00Z")
    monkeypatch.setattr(engine.runner, "current_user", lambda: "fixture")
    frame = _udp_frame("192.168.10.5", "192.168.10.1", 44818, 52000, _enip_list_identity())
    path = _write_pcap(tmp_path / "fixture.pcap", [frame])
    return main.build_parser().parse_args([
        "passive", "--pcap", str(path), "--format", "json", "--no-history",
        "--outfile", str(tmp_path / "console"),
    ])


def test_passive_exports_match_across_entry_points(passive_args, tmp_path):
    main.run_passive(passive_args)
    passive_args.outfile = str(tmp_path / "background")
    result = engine.passive_job(passive_args, jobs.Job("passive"))
    console = json.loads((tmp_path / "console.json").read_text(encoding="utf-8"))
    assert console["iec62443"] == result.data["iec62443"]
    assert "iec62443" not in result.data["scan"]
    assert console["hosts"][0]["model"] == "1756-L61"
    assert console["scan"]["commands_run"] == 0
    assert console["scan"]["capture_digest"]["bytes"] == Path(passive_args.pcap).stat().st_size
    assert console["scan"]["assessment"]["rules"]["risk.py"]
    assert console == json.loads((tmp_path / "background.json").read_text(encoding="utf-8"))


def test_cancel_after_render_skips_persistence(passive_args, tmp_path, monkeypatch):
    job = jobs.Job("passive")
    passive_args.no_history = False
    monkeypatch.setattr(engine.history, "save_snapshot", lambda *a, **kw: pytest.fail("saved"))
    with pytest.raises(jobs.JobCancelled):
        engine.passive_job(passive_args, job, on_report=lambda *_: job.cancel())
    assert not list(tmp_path.glob("*.json"))


def test_threshold_preserves_inventory_exports_and_console_exit(passive_args, tmp_path):
    baseline = engine.history.save_snapshot([], meta={"mode": "passive"})
    passive_args.compare = str(baseline)
    passive_args.fail_on_drift = "low"
    passive_args.no_history = False
    passive_args.report_name = str(tmp_path / "preferred")
    result = engine.passive_job(passive_args, jobs.Job("passive"))
    assert result.outcome["state"] == "threshold_met"
    assert result.outcome["exit_code"] == 3
    assert {a["kind"] for a in result.artifacts} == {"snapshot", "json"}
    assert all(Path(a["path"]).is_file() for a in result.artifacts)
    assert (tmp_path / "preferred.json").is_file()
    assert not (tmp_path / "console.json").exists()
    assert "outcome" not in result.data["scan"]
    with pytest.raises(SystemExit) as exc:
        main.run_passive(passive_args)
    assert exc.value.code == 3


def test_no_comparison_is_not_a_pass(passive_args):
    passive_args.fail_on_drift = "high"
    result = engine.passive_job(passive_args, jobs.Job("passive"))
    assert result.outcome["state"] == "not_evaluated"
    assert result.outcome["limitations"]
    assert result.outcome["exit_code"] == 0


@pytest.mark.parametrize("exc,state,code", [
    (jobs.JobCancelled(), "cancelled", None),
    (engine.EngineError("bad input", code=2), "failed", 2),
    (ValueError("unexpected"), "failed", 1),
])
def test_terminal_outcome_without_result(exc, state, code):
    def work(job):
        raise exc
    job = jobs.Job("demo")
    jobs.JobManager()._run(job, work)
    assert job.status == state and job.result is None
    assert job.events()[-1].data["outcome"] == job.outcome == {"state": state, "exit_code": code}
