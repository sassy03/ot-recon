import json
import zipfile

import pytest

from ot_recon.core import evidence, history
from tests.test_comparison import ACTIVE, snapshot


def test_reproducibility_inputs_are_secret_free():
    manifest = evidence.assessment(ACTIVE, {"cve": {"api_key": "secret"}})
    assert manifest == evidence.assessment(ACTIVE, {})
    assert all(manifest["rules"].values()) and all(manifest["knowledge"].values())
    changed = evidence.assessment(ACTIVE, {"zones": {"lab": ["10.0.0.0/24"]}})
    assert manifest["policy"] != changed["policy"]
    before = snapshot(dict(ACTIVE, assessment=manifest))
    after = snapshot(dict(ACTIVE, assessment=changed), risks=[])
    delta = history.compare_snapshots(before, after)
    assert "Assessment policy changed." in delta["limitations"]
    assert "unverified_findings" in delta["host_changes"]["10.0.0.1"]


def test_wording_and_cve_order_do_not_define_finding():
    old = snapshot(risks=[{"finding": "Old", "cve": "A, B"}])
    new = snapshot(risks=[{"finding": "New", "cve": "B, A"}])
    for snap in (old, new):
        evidence.identify(snap["hosts"][0])
    assert not history.compare_snapshots(old, new)["host_changes"]
    assert "finding_id" in json.dumps(old)


def test_snapshot_bundle_is_optional_and_exclusive(tmp_path):
    from tests.test_snapshot_schema import FIXTURES
    source = FIXTURES / "v0.json"
    bundle = tmp_path / "legacy.zip"
    info = evidence.package(source, bundle)
    with zipfile.ZipFile(bundle) as archive:
        assert archive.read("snapshot.json") == source.read_bytes()
        assert set(archive.namelist()) == {"snapshot.json", "manifest.json"}
    assert evidence.verify(bundle, info["sha256"])["external_digest"]
    with pytest.raises(ValueError, match="SHA-256"):
        evidence.verify(bundle, "0" * 64)
    with pytest.raises(FileExistsError):
        evidence.package(source, bundle)
    with pytest.raises(ValueError, match="no recorded"):
        evidence.package(source, tmp_path / "other.zip", source)
    with zipfile.ZipFile(bundle, "a") as archive:
        archive.writestr("../extra", b"extra")
    with pytest.raises(ValueError, match="unexpected"):
        evidence.verify(bundle)


def test_capture_binding_tamper_and_cancellation(tmp_path):
    from ot_recon.core import jobs
    capture = tmp_path / "input.pcap"
    capture.write_bytes(b"fixture")
    snapshot = history.save_snapshot([], meta={"capture_digest": evidence.fingerprint(capture)})
    bundle = tmp_path / "run.zip"
    job = jobs.Job("evidence")
    job.cancel()
    with pytest.raises(jobs.JobCancelled):
        evidence.package(snapshot, bundle, capture, job.check_cancelled)
    assert not bundle.exists()
    capture.write_bytes(b"changed")
    with pytest.raises(ValueError, match="does not match"):
        evidence.package(snapshot, bundle, capture)
    assert not bundle.exists()
    capture.write_bytes(b"fixture")
    evidence.package(snapshot, bundle, capture)
    check = evidence.verify(bundle)
    assert check["members"]["capture.bin"] == evidence.fingerprint(capture)
    forged = tmp_path / "changed.zip"
    with zipfile.ZipFile(bundle) as src, zipfile.ZipFile(forged, "w") as dst:
        for key in src.namelist():
            dst.writestr(key, src.read(key) if key != "capture.bin" else b"changed")
    with pytest.raises(ValueError, match="mismatch"):
        evidence.verify(forged)


def test_bundle_job_through_parser(tmp_path, capsys):
    from ot_recon import main
    parser = main.build_parser()
    snapshot = history.save_snapshot([])
    capsys.readouterr()  # Discard the history writer's separate status line.
    bundle = tmp_path / "result.zip"
    main.run_evidence(parser.parse_args(["evidence", "pack", "--snapshot", str(snapshot),
                                         "--out", str(bundle)]))
    info = json.loads(capsys.readouterr().out)
    main.run_evidence(parser.parse_args(["evidence", "verify", "--bundle", str(bundle),
                                         "--sha256", info["sha256"]]))
    assert json.loads(capsys.readouterr().out)["integrity"] == "verified"
