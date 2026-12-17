import importlib.util
import json
import sys
from unittest.mock import patch

import pytest
import yaml

from ot_recon import main as main_module
from ot_recon.core import cve as cve_module
from ot_recon.core import poc


GOOD_MODULE = '''
META = {
    "cve": "CVE-2025-9999",
    "name": "test module",
    "vendor": "Siemens",
    "affected": "S7-1500",
    "description": "unit-test module",
    "safety": {
        "destructive": False,
        "requires_lab": True,
        "single_target_only": True,
        "timeout_s": 10,
    },
}


def check(target, context):
    return {
        "applicable": True,
        "evidence": f"reached {target} with marker {context.get('marker')}",
        "details": {"target": target},
    }
'''


def _write_module(tmp_path, name="good.py", source=GOOD_MODULE):
    path = tmp_path / name
    path.write_text(source, encoding="utf-8")
    return path


def _run_cli(argv):
    with patch.object(sys, "argv", ["ot-recon"] + argv):
        main_module.main()


# --- metadata is read statically ---

def test_load_meta_reads_dict_without_executing(tmp_path):
    path = tmp_path / "dangerous.py"
    path.write_text(
        'raise RuntimeError("must not execute")\n'
        'META = {"cve": "CVE-2025-0001", "name": "x", "safety": {}}\n'
    )

    meta = poc.load_meta(path)

    assert meta["cve"] == "CVE-2025-0001"


def test_load_meta_rejects_missing_meta(tmp_path):
    path = tmp_path / "nometa.py"
    path.write_text("X = 1\n")

    with pytest.raises(ValueError, match="META"):
        poc.load_meta(path)


def test_validate_meta_accepts_good_module(tmp_path):
    meta = poc.load_meta(_write_module(tmp_path))
    assert poc.validate_meta(meta) == []


GOOD_META = {
    "cve": "CVE-2025-9999",
    "name": "test module",
    "safety": {"destructive": False, "requires_lab": True, "timeout_s": 10},
}


def test_validate_meta_reports_missing_and_bad_types():
    errors = poc.validate_meta({
        "cve": "CVE-2025-1",
        "name": "x",
        "safety": {"destructive": "no", "timeout_s": -1},
    })
    text = " ".join(errors)
    assert "destructive" in text
    assert "timeout_s" in text

    assert any("name" in e for e in poc.validate_meta({"cve": "x", "safety": {}}))
    assert any("safety" in e for e in poc.validate_meta({"cve": "x", "name": "y"}))


# --- scaffolding ---

def test_scaffold_writes_valid_non_destructive_module(tmp_path):
    path = poc.scaffold("CVE-2025-1234", out_dir=tmp_path, vendor="Siemens")

    assert path.exists() and path.suffix == ".py"
    meta = poc.load_meta(path)
    assert poc.validate_meta(meta) == []
    assert meta["cve"] == "CVE-2025-1234"
    assert meta["safety"]["destructive"] is False

    spec = importlib.util.spec_from_file_location("scaffold_under_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    result = module.check("192.0.2.10", {"ports": []})
    assert result["applicable"] is None
    assert "no open TCP ports" in result["evidence"]


def test_scaffold_refuses_to_overwrite(tmp_path):
    poc.scaffold("CVE-2025-1234", out_dir=tmp_path)

    with pytest.raises(FileExistsError):
        poc.scaffold("CVE-2025-1234", out_dir=tmp_path)


def test_list_pocs_reports_good_and_invalid_modules(tmp_path):
    _write_module(tmp_path)
    (tmp_path / "broken.py").write_text("X = 1\n")

    entries = {e["name"]: e for e in poc.list_pocs(tmp_path)}

    assert entries["good"]["errors"] == []
    assert entries["good"]["meta"]["cve"] == "CVE-2025-9999"
    assert entries["broken"]["errors"]


# --- safety gates ---

def test_gate_requires_lab():
    meta = dict(GOOD_META)
    with pytest.raises(poc.PocRefused, match="--lab"):
        poc.check_gates("10.0.0.5", meta, lab=False, authorized=True)


def test_gate_requires_authorized():
    meta = dict(GOOD_META)
    with pytest.raises(poc.PocRefused, match="--authorized"):
        poc.check_gates("10.0.0.5", meta, lab=True, authorized=False)


def test_gate_refuses_public_target():
    meta = dict(GOOD_META)
    with pytest.raises(poc.PocRefused, match="private"):
        poc.check_gates("8.8.8.8", meta, lab=True, authorized=True)


def test_gate_refuses_subnet_target():
    meta = dict(GOOD_META)
    with pytest.raises(poc.PocRefused, match="single private"):
        poc.check_gates("10.0.0.0/24", meta, lab=True, authorized=True)


def test_gate_refuses_destructive_module():
    meta = {"cve": "CVE-1", "name": "x",
            "safety": {"destructive": True, "timeout_s": 5}}
    with pytest.raises(poc.PocRefused, match="destructive"):
        poc.check_gates("10.0.0.5", meta, lab=True, authorized=True)

    # ...unless the operator explicitly opts in on a disposable lab.
    poc.check_gates("10.0.0.5", meta, lab=True, authorized=True,
                    allow_destructive=True)


def test_gate_refuses_cve_mismatch():
    meta = dict(GOOD_META)
    with pytest.raises(poc.PocRefused, match="not the requested"):
        poc.check_gates("10.0.0.5", meta, lab=True, authorized=True,
                        expected_cve="CVE-2020-0001")


# --- running modules ---

def test_run_poc_success_passes_target_and_context(tmp_path):
    path = _write_module(tmp_path)

    result = poc.run_poc(
        path, "10.0.0.5", context={"marker": "abc"},
        lab=True, authorized=True,
    )

    assert result["ok"] is True
    assert result["result"]["applicable"] is True
    assert "10.0.0.5" in result["result"]["evidence"]
    assert "abc" in result["result"]["evidence"]
    assert result["meta"]["cve"] == "CVE-2025-9999"


def test_run_poc_reports_module_exception(tmp_path):
    path = _write_module(tmp_path, "boom.py", '''
META = {"cve": "CVE-2025-9998", "name": "boom", "safety": {"timeout_s": 5}}
def check(target, context):
    raise RuntimeError("nope")
''')

    result = poc.run_poc(path, "10.0.0.5", lab=True, authorized=True)

    assert result["ok"] is False
    assert "RuntimeError" in result["error"]
    assert result["traceback"]


def test_run_poc_enforces_timeout(tmp_path):
    path = _write_module(tmp_path, "slow.py", '''
import time
META = {"cve": "CVE-2025-9997", "name": "slow", "safety": {"timeout_s": 30}}
def check(target, context):
    time.sleep(10)
    return {"applicable": True}
''')

    result = poc.run_poc(path, "10.0.0.5", lab=True, authorized=True, timeout=1)

    assert result["ok"] is False
    assert result["timeout"] is True


def test_run_poc_refused_returns_structured_refusal(tmp_path):
    path = _write_module(tmp_path)

    result = poc.run_poc(path, "10.0.0.5", lab=False, authorized=True)

    assert result["ok"] is False
    assert result["refused"] is True
    assert "--lab" in result["error"]


def test_run_poc_missing_module_is_a_clean_error(tmp_path):
    result = poc.run_poc(tmp_path / "nope.py", "10.0.0.5",
                         lab=True, authorized=True)

    assert result["ok"] is False
    assert "not found" in result["error"]


def test_run_poc_rejects_module_without_check(tmp_path):
    path = _write_module(tmp_path, "nocheck.py", '''
META = {"cve": "CVE-2025-9996", "name": "nocheck", "safety": {"timeout_s": 5}}
def not_check(target, context):
    return {}
''')

    result = poc.run_poc(path, "10.0.0.5", lab=True, authorized=True)

    assert result["ok"] is False
    assert "callable check" in result["error"]


def test_run_poc_wraps_non_dict_result(tmp_path):
    path = _write_module(tmp_path, "strresult.py", '''
META = {"cve": "CVE-2025-9995", "name": "str", "safety": {"timeout_s": 5}}
def check(target, context):
    return "ok"
''')

    result = poc.run_poc(path, "10.0.0.5", lab=True, authorized=True)

    assert result["ok"] is True
    assert result["result"]["applicable"] is None
    assert "expected dict" in result["result"]["evidence"]


def test_run_poc_rejects_invalid_metadata(tmp_path):
    path = _write_module(tmp_path, "badmeta.py", '''
META = {"cve": "CVE-2025-9994", "safety": {"timeout_s": 5}}
def check(target, context):
    return {"applicable": True}
''')

    result = poc.run_poc(path, "10.0.0.5", lab=True, authorized=True)

    assert result["ok"] is False
    assert "invalid module metadata" in result["error"]


def test_load_meta_reports_syntax_error(tmp_path):
    path = tmp_path / "syntax.py"
    path.write_text("def (:\n")

    with pytest.raises(ValueError, match="syntax error"):
        poc.load_meta(path)


def test_validate_meta_rejects_timeout_over_max():
    errors = poc.validate_meta({
        "cve": "CVE-1", "name": "x",
        "safety": {"timeout_s": poc.MAX_TIMEOUT_S + 1},
    })

    assert any("timeout_s" in e for e in errors)


def test_format_result_success_and_refusal():
    ok = poc.format_result({
        "ok": True, "duration_s": 0.1,
        "meta": {"cve": "CVE-1"},
        "result": {"applicable": True, "evidence": "saw it"},
    })
    assert "CVE-1" in ok and "APPLICABLE" in ok and "saw it" in ok

    refused = poc.format_result({"ok": False, "refused": True, "error": "no"})
    assert "Refused" in refused


# --- CLI ---

def test_cli_scaffold_and_list(tmp_path, capsys):
    _run_cli(["poc", "scaffold", "--cve", "CVE-2025-4321", "--out", str(tmp_path)])

    assert (tmp_path / "CVE-2025-4321.py").exists()
    capsys.readouterr()

    _run_cli(["poc", "list", "--dir", str(tmp_path)])
    out = capsys.readouterr().out

    assert "CVE-2025-4321" in out and "[ok]" in out


def test_cli_validate_refuses_without_lab(tmp_path, capsys):
    path = _write_module(tmp_path)

    with pytest.raises(SystemExit) as exc:
        _run_cli(["poc", "validate", "--module", str(path),
                  "--target", "10.0.0.5", "--authorized"])

    assert exc.value.code == 2
    assert "--lab" in capsys.readouterr().out


def test_cli_validate_refuses_public_target(tmp_path, capsys):
    path = _write_module(tmp_path)

    with pytest.raises(SystemExit) as exc:
        _run_cli(["poc", "validate", "--module", str(path),
                  "--target", "8.8.8.8", "--lab", "--authorized"])

    assert exc.value.code == 2
    assert "private" in capsys.readouterr().out


def test_cli_validate_runs_against_lab_target(tmp_path, capsys):
    path = _write_module(tmp_path)

    _run_cli(["poc", "validate", "--module", str(path),
              "--target", "10.0.0.5", "--lab", "--authorized"])

    out = capsys.readouterr().out
    assert "PoC check completed" in out and "APPLICABLE" in out


def test_cli_poc_can_be_disabled_by_config(tmp_path, capsys):
    cfg = tmp_path / "site.yaml"
    cfg.write_text("poc:\n  enabled: false\n")

    _run_cli(["poc", "list", "--config", str(cfg)])

    assert "disabled" in capsys.readouterr().out


def test_select_host_from_snapshot(tmp_path):
    snapshot = tmp_path / "snap.json"
    snapshot.write_text(json.dumps({"hosts": [
        {"ip": "10.0.0.1", "vendor": "Siemens"},
        {"ip": "10.0.0.2", "vendor": "B&R Automation"},
    ]}))

    loaded = main_module._load_json_arg(str(snapshot))

    assert main_module._select_host(loaded, "10.0.0.2")["vendor"] == "B&R Automation"

    with pytest.raises(ValueError, match="multiple hosts"):
        main_module._select_host(loaded)

    with pytest.raises(ValueError, match="no host"):
        main_module._select_host(loaded, "10.0.0.9")


def test_cli_assess_uses_isolated_db(tmp_path, capsys, monkeypatch):
    db_path = tmp_path / "db.yaml"
    db_path.write_text(yaml.safe_dump({
        "siemens": [{
            "id": "TEST-CVE-1",
            "title": "test",
            "match": {"model_contains": ["S7-1500"], "firmware_lt": "1.5.0"},
            "severity": "High",
        }],
    }))
    monkeypatch.setattr(cve_module, "CVE_DB_YAML", db_path)

    host = tmp_path / "host.json"
    host.write_text(json.dumps({
        "vendor": "Siemens", "model": "S7-1500", "firmware": "1.2.0",
        "evidence": [], "ot_ports": [],
    }))

    _run_cli(["poc", "assess", "--cve", "TEST-CVE-1", "--host", str(host)])

    out = capsys.readouterr().out
    assert '"status": "confirmed"' in out
    assert "TEST-CVE-1: confirmed" in out
