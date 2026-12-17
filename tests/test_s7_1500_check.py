import importlib.util
from pathlib import Path
from unittest.mock import patch

from ot_recon.core import poc
from ot_recon.core.protocols import s7


def _load_check_module():
    path = Path(__file__).resolve().parent.parent / "pocs" / "CVE-2026-136161.py"
    spec = importlib.util.spec_from_file_location("cve_2026_136161_check", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CHECK = _load_check_module()


def _info(mlfb="6ES7 515-2AM01-0AB0", firmware="V3.1.0"):
    return {
        "model": mlfb,
        "mlfb": mlfb,
        "firmware": firmware,
        "model_family": "S7-1500",
    }


def _run_check(info, probe):
    with patch.object(s7, "query_s7_info", return_value=info), \
            patch.object(s7, "probe_put_get", return_value=probe):
        return CHECK.check("10.0.0.5", {"ports": [{"port": 102, "state": "open"}]})


def test_builtin_module_is_valid_and_listed_in_default_pocs_dir():
    entries = {e["name"]: e for e in poc.list_pocs()}
    entry = entries["CVE-2026-136161"]

    assert entry["errors"] == []
    assert entry["meta"]["cve"] == "CVE-2026-136161"
    assert entry["meta"]["safety"]["destructive"] is False


def test_old_s7_1500_is_potentially_affected_even_if_firmware_unknown():
    result = _run_check(
        _info(mlfb="6ES7515-2AM02-0AB0", firmware=None),
        {"status": "blocked", "message": "PUT/GET disabled"},
    )

    assert result["applicable"] is True
    assert result["details"]["affected_by_version"] is True
    assert result["details"]["put_get_exposure"] == "blocked"
    assert result["details"]["exploitation_performed"] is False
    assert "Potentially affected" in result["evidence"]
    assert "not exploited" in result["evidence"]


def test_fixed_capable_model_below_4_2_is_potentially_affected():
    result = _run_check(
        _info(mlfb="6ES7 511-1AL03-0AB0", firmware="V4.1.9"),
        {"status": "allowed", "message": "success"},
    )

    assert result["applicable"] is True
    assert result["details"]["put_get_exposure"] == "reachable"


def test_fixed_capable_model_at_4_2_is_not_affected():
    result = _run_check(
        _info(mlfb="6ES7 511-1AL03-0AB0", firmware="V4.2.0"),
        {"status": "allowed", "message": "success"},
    )

    assert result["applicable"] is False
    assert "Not affected" in result["evidence"]


def test_fixed_capable_model_with_unknown_firmware_is_inconclusive():
    result = _run_check(
        _info(mlfb="6ES7511-1AL03-0AB0", firmware=None),
        {"status": "allowed", "message": "success"},
    )

    assert result["applicable"] is None
    assert result["details"]["affected_by_version"] is None


def test_s7_300_is_not_affected_and_skips_put_get_probe():
    info = _info(mlfb="6ES7 315-2EH14-0AB0", firmware="V3.3.12")
    info["model_family"] = "S7-300"
    with patch.object(s7, "query_s7_info", return_value=info), \
            patch.object(s7, "probe_put_get") as mock_probe:
        result = CHECK.check("10.0.0.5", {})

    assert result["applicable"] is False
    assert result["details"]["product_affected"] is False
    assert result["details"]["put_get_probe"]["status"] == "skipped"
    mock_probe.assert_not_called()


def test_no_s7_reply_is_inconclusive():
    with patch.object(s7, "query_s7_info", return_value={}):
        result = CHECK.check("10.0.0.5", {})

    assert result["applicable"] is None
    assert result["details"]["exploitation_performed"] is False
    assert "No readable S7" in result["evidence"]


def test_s7_probe_read_var_frame_is_read_only():
    frame = s7._build_s7_read_var()

    assert frame[:2] == b"\x03\x00"
    assert b"\x04\x01" in frame           # Read Var, one item
    assert b"\x81\x00\x00\x00" in frame   # inputs area, address 0


def test_s7_read_var_reply_classification():
    allowed = s7._tpkt(
        s7._COTP_DT
        + bytes.fromhex("32030000000100020005 0000".replace(" ", ""))
        + bytes.fromhex("0401")
        + bytes.fromhex("ff04000800")
    )
    assert s7._parse_read_var_reply(allowed)["status"] == "allowed"

    disabled = s7._tpkt(
        s7._COTP_DT
        + bytes.fromhex("32030000000100000000 8104".replace(" ", ""))
    )
    parsed = s7._parse_read_var_reply(disabled)
    assert parsed["status"] == "blocked"
    assert parsed["error"] == "0x8104"

    denied = s7._tpkt(
        s7._COTP_DT
        + bytes.fromhex("32030000000100020005 0000".replace(" ", ""))
        + bytes.fromhex("0401")
        + bytes.fromhex("03000000")
    )
    assert s7._parse_read_var_reply(denied)["status"] == "blocked"
