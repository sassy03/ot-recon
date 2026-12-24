import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from ot_recon.core import artifacts, engine, evidence, history, jobs

pytest.importorskip("flask")
from ot_recon.webapp.api import create_app

URL = "/api/artifacts"
AUTH = {"X-OT-Token": "test"}


@pytest.fixture
def client():
    return create_app("test").test_client()


def rows(client):
    response = client.get(URL, headers=AUTH)
    assert response.status_code == 200
    return response.json["artifacts"]


def operate(client, row, action="verify", **params):
    return client.post(URL, headers=AUTH, json=dict(name=row["name"], version=row["version"],
                                                   action=action, **params))


def test_library_scope(client, tmp_path, monkeypatch):
    root = engine.OUTPUT_DIR
    for name in ("a.HTML", "x.csv", "data.json", "a.zip", "cve_cache.json", ".hidden.json", "audit.xml"):
        (root / name).write_bytes(b"test")
    (root / "nested").mkdir()
    (root / "nested/file.html").touch()
    private = tmp_path / "outside.json"
    private.touch()
    alias = root / "alias.json"
    alias.touch()
    original = Path.lstat

    def linked(path):
        if path == alias:
            return SimpleNamespace(st_mode=original(path).st_mode, st_nlink=2)
        return original(path)

    monkeypatch.setattr(Path, "lstat", linked)
    assert client.get(URL).status_code == 401
    assert client.post(URL).status_code == 401
    assert client.get(URL + "/download").status_code == 401
    items = rows(client)
    assert {r["name"] for r in items} == {"a.HTML", "x.csv", "data.json", "a.zip"}
    for name in ("../outside.json", str(private), "nested/file.html", "alias.json", "cve_cache.json"):
        assert operate(client, dict(name=name, version="")).status_code == 404
    row = items[0]
    with client.get(URL + "/download", headers=AUTH,
                    query_string=dict(name=row["name"], version=row["version"])) as resp:
        assert resp.data == b"test"
        assert "attachment" in resp.headers["Content-Disposition"]


def test_legacy_integrity(client):
    path = engine.OUTPUT_DIR / "legacy.csv"
    path.write_bytes(b"first")
    row, = rows(client)
    assert row["status"] == "unchecked"
    assert operate(client, row, expected="oops").status_code == 400
    assert operate(client, row, expected="0"*64).json["status"] == "mismatch"
    assert "sha256" not in rows(client)[0]
    assert operate(client, row).json["status"] == "recorded"
    digest = hashlib.sha256(b"first").hexdigest()
    assert operate(client, row, expected=digest.upper()).json["status"] == "verified"
    path.write_bytes(b"second")
    assert operate(client, row).status_code == 409
    changed, = rows(client)
    assert changed["status"] == "changed"
    assert operate(client, changed).json["status"] == "mismatch"
    assert rows(client)[0]["sha256"] == digest
    operate(client, changed, "archive")
    assert operate(client, changed, "delete", confirmation=path.name).status_code == 409
    assert path.exists()


def test_indexed_job_and_retention(client):
    path = engine.OUTPUT_DIR / "test.html"
    path.write_bytes(b"test")
    snap = history.save_snapshot([], meta={})
    result = jobs.JobResult("report", data={"snapshot": str(snap)},
                            artifacts=[dict(kind="html", path=str(path))])
    assert engine.run_indexed(lambda a, j: result, SimpleNamespace(), None) is result
    row, = rows(client)
    assert row["source_path"] == str(snap)
    assert row["status"] == "recorded"
    snap.write_bytes(b"replacement")
    assert "source_path" not in rows(client)[0]
    assert operate(client, row, "delete", confirmation=path.name).status_code == 409
    assert operate(client, row, "archive").json["archived"]
    assert operate(client, row, "delete", confirmation=path.name).status_code == 409
    assert operate(client, row).json["status"] == "verified"
    assert not operate(client, row, "restore").json["archived"]
    operate(client, row, "archive")
    assert operate(client, row, "delete", confirmation="other").status_code == 409
    assert operate(client, row, "delete", confirmation=path.name).json["status"] == "deleted"
    assert not rows(client) and snap.exists()


def test_evidence_manifest(client):
    snap = history.save_snapshot([], meta={})
    bundle = engine.OUTPUT_DIR / "export.zip"
    info = evidence.package(snap, bundle)
    result = operate(client, rows(client)[0], expected=info["sha256"]).json
    assert result["manifest_valid"] and result["status"] == "verified"
    bundle.write_bytes(b"bad")
    result = operate(client, rows(client)[0]).json
    assert result["status"] == "invalid" and not result["manifest_valid"]
    assert result["sha256"] == info["sha256"]


def test_race_and_index_failure(client, monkeypatch):
    path = engine.OUTPUT_DIR / "test.json"
    path.write_bytes(b"first")
    fingerprint = evidence.fingerprint

    def replace(p):
        result = fingerprint(p)
        p.write_bytes(b"second")
        return result

    monkeypatch.setattr(evidence, "fingerprint", replace)
    assert operate(client, rows(client)[0]).status_code == 409
    assert rows(client)[0]["status"] == "unchecked"
    result = jobs.JobResult("tags", artifacts=[dict(kind="json", path=str(path))])
    assert engine.run_indexed(lambda a, j: result, SimpleNamespace(), None) is result
    assert rows(client)[0]["status"] == "unchecked"
