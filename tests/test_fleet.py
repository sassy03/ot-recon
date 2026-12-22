import pytest

from ot_recon import main
from ot_recon.core import engine, evidence, jobs
from tests.test_assets import DEVICE, saved


def run(action, site="A", *words):
    args = main.build_parser().parse_args(["assets", action, "--site", site, *words])
    return engine.assets_job(args, jobs.Job("assets")).data


def test_sites_isolate_approvals_and_run_ids(tmp_path):
    a = saved(tmp_path, "one", DEVICE)
    b = saved(tmp_path, "two", dict(DEVICE, firmware="2"))
    for site in ("A", "a"):
        first = run("reconcile", site, "--snapshot", str(a))["run"]
        run("approve", site, "--run", str(first), "--name", "gold", "--note", "checked")
    with pytest.raises(engine.EngineError):
        run("compare", "A", "--name", "gold", "--run", str(first))
    new = run("reconcile", "A", "--snapshot", str(b), "--keep", "1")
    assert [r["compressed"] for r in run("runs")["runs"]] == [0, 1]
    assert run("compare", "A", "--run", "1", "--name", "gold")["reviewed_drift"]["events"] == []
    assert run("compare", "A", "--run", str(new["run"]), "--name", "gold")["host_changes"]
    run("revoke", "A", "--name", "gold", "--note", "superseded")
    assert not run("baselines", "a")["baselines"][0]["revoked"]
    assert run("baselines", "A")["baselines"][0]["revoked"]
    assert [r["active"] for r in run("fleet")["sites"]] == [1, 1]


def test_import_requires_external_digest_and_replays(tmp_path):
    bundle = tmp_path / "bundle.zip"
    manifest = evidence.package(saved(tmp_path, "source", DEVICE), bundle)
    with pytest.raises(engine.EngineError):
        run("import", "B", "--bundle", str(bundle), "--sha256", "bad")
    assert not run("fleet")["sites"]
    args = ("import", "B", "--bundle", str(bundle), "--sha256", manifest["sha256"])
    assert run(*args)["replay"] is False
    assert run(*args)["replay"] is True
    assert len(run("runs", "B")["runs"]) == 1
