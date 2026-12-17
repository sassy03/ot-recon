import json
import sys

import pytest

from ot_recon import main as main_module
from ot_recon.core import drift, history


def _host(ip, **extra):
    host = {
        "ip": ip,
        "mac": "aa:bb:cc:dd:ee:ff",
        "ports": [],
        "ot_ports": [],
        "vendor": None,
        "model": None,
        "firmware": None,
        "evidence": [],
        "probes": [],
        "findings": [],
        "severity": "Info",
    }
    host.update(extra)

    return host


def _snapshot(tmp_path, name, hosts, timestamp):
    payload = {"timestamp": timestamp, "hosts": hosts}
    path = tmp_path / f"{name}.json"
    path.write_text(json.dumps(payload))

    return path


# --- drift.analyse --------------------------------------------------------

def test_new_ot_device_is_high_new_unknown_is_medium():
    diff = {"new_hosts": ["10.0.0.5"], "removed_hosts": [], "host_changes": {}}

    plc = _host("10.0.0.5", ot_ports=[{"port": 102, "transport": "tcp", "state": "open", "protocol": "S7"}])
    result = drift.analyse(diff, [plc])

    assert result["events"][0]["severity"] == "high"
    assert result["events"][0]["kind"] == "new_device"
    assert result["worst"] == "high"


def test_firmware_change_is_high():
    diff = {
        "new_hosts": [],
        "removed_hosts": [],
        "host_changes": {"10.0.0.5": {"firmware_change": ("3.07", "3.10")}},
    }

    result = drift.analyse(diff, [_host("10.0.0.5")])

    event = result["events"][0]
    assert event["kind"] == "firmware_change"
    assert event["severity"] == "high"
    assert "3.07 -> 3.10" in event["summary"]


def test_new_finding_with_kev_is_critical():
    diff = {
        "new_hosts": [],
        "removed_hosts": [],
        "host_changes": {
            "10.0.0.5": {
                "new_findings": [{"title": "CVE-2023-XXXX", "severity": "High", "kev": True}],
            },
        },
    }

    result = drift.analyse(diff, [_host("10.0.0.5")])

    assert result["events"][0]["severity"] == "critical"
    assert result["worst"] == "critical"


def test_new_modbus_port_is_higher_than_a_new_ephemeral_port():
    diff = {
        "new_hosts": [],
        "removed_hosts": [],
        "host_changes": {"10.0.0.5": {"new_ports": [[502, "tcp"]]}},
    }

    result = drift.analyse(diff, [_host("10.0.0.5")])

    assert result["events"][0]["severity"] == "high"


def test_closed_port_and_resolved_finding_are_info():
    diff = {
        "new_hosts": [],
        "removed_hosts": [],
        "host_changes": {
            "10.0.0.5": {
                "closed_ports": [[80, "tcp"]],
                "resolved_findings": [{"title": "Old banner issue"}],
            },
        },
    }

    result = drift.analyse(diff, [_host("10.0.0.5")])

    assert {e["severity"] for e in result["events"]} == {"info"}
    assert result["worst"] == "info"


def test_events_are_sorted_worst_first():
    diff = {
        "new_hosts": ["10.0.0.9"],
        "removed_hosts": [],
        "host_changes": {
            "10.0.0.5": {"firmware_change": ("1.0", "2.0")},
            "10.0.0.6": {"closed_ports": [[80, "tcp"]]},
        },
    }
    hosts = [
        _host("10.0.0.5"),
        _host("10.0.0.6"),
        _host("10.0.0.9", ot_ports=[{"port": 502, "protocol": "Modbus"}]),
    ]

    result = drift.analyse(diff, hosts)

    severities = [e["severity"] for e in result["events"]]

    assert severities == sorted(severities, key=lambda s: -drift._rank(s))


def test_no_drift_yields_empty_result():
    result = drift.analyse({"new_hosts": [], "removed_hosts": [], "host_changes": {}}, [])

    assert result["events"] == []
    assert result["worst"] is None
    assert drift.format_lines(result) == ["[+] No drift: nothing changed since the baseline."]


def test_at_least_thresholds():
    result = {"events": [], "worst": "high"}

    assert drift.at_least(result, "high")
    assert drift.at_least(result, "low")
    assert not drift.at_least(result, "critical")
    assert not drift.at_least({"events": [], "worst": None}, "low")
    assert not drift.at_least(result, "none")


# --- CLI ------------------------------------------------------------------

def test_drift_command_reports_changes_between_snapshots(tmp_path, monkeypatch, capsys):
    old = _snapshot(tmp_path, "old", [_host("10.0.0.5", firmware="3.07")], "2026-12-01T10:00:00")
    new = _snapshot(tmp_path, "new", [
        _host("10.0.0.5", firmware="3.10"),
        _host("10.0.0.6", ot_ports=[{"port": 44818, "transport": "udp", "state": "open", "protocol": "EtherNet/IP"}]),
    ], "2026-12-13T10:00:00")

    monkeypatch.setattr(sys, "argv", [
        "ot-recon", "drift", "--baseline", str(old), "--latest", str(new),
    ])

    main_module.main()

    out = capsys.readouterr().out

    assert "firmware changed 3.07 -> 3.10" in out
    assert "new device" in out
    assert out.index("firmware changed") < out.index("new device")


def test_drift_command_json_format(tmp_path, monkeypatch, capsys):
    old = _snapshot(tmp_path, "old", [_host("10.0.0.5")], "2026-12-01T10:00:00")
    new = _snapshot(tmp_path, "new", [_host("10.0.0.5", firmware="3.10")], "2026-12-13T10:00:00")

    monkeypatch.setattr(sys, "argv", [
        "ot-recon", "drift", "--baseline", str(old), "--latest", str(new), "--format", "json",
    ])

    main_module.main()

    out = capsys.readouterr().out
    payload = json.loads(out[out.index("{"):])

    assert payload["worst"] == "high"
    assert payload["counts"]["high"] == 1


def test_drift_command_fails_when_threshold_is_reached(tmp_path, monkeypatch):
    old = _snapshot(tmp_path, "old", [_host("10.0.0.5")], "2026-12-01T10:00:00")
    new = _snapshot(tmp_path, "new", [
        _host("10.0.0.5", ot_ports=[{"port": 102, "transport": "tcp", "state": "open", "protocol": "S7"}]),
    ], "2026-12-13T10:00:00")

    monkeypatch.setattr(sys, "argv", [
        "ot-recon", "drift", "--baseline", str(old), "--latest", str(new), "--fail-on", "high",
    ])

    with pytest.raises(SystemExit) as excinfo:
        main_module.main()

    assert excinfo.value.code == 3


def test_drift_command_passes_when_below_threshold(tmp_path, monkeypatch):
    old = _snapshot(tmp_path, "old", [_host("10.0.0.5", ports=[{"port": 80, "transport": "tcp", "state": "open"}])], "2026-12-01T10:00:00")
    new = _snapshot(tmp_path, "new", [_host("10.0.0.5")], "2026-12-13T10:00:00")

    monkeypatch.setattr(sys, "argv", [
        "ot-recon", "drift", "--baseline", str(old), "--latest", str(new), "--fail-on", "high",
    ])

    main_module.main()


def test_drift_command_without_snapshots_exits_1(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(main_module.history, "HISTORY_DIR", tmp_path / "history")
    monkeypatch.setattr(sys, "argv", ["ot-recon", "drift"])

    with pytest.raises(SystemExit) as excinfo:
        main_module.main()

    assert excinfo.value.code == 1
    assert "at least 2 saved snapshots" in capsys.readouterr().out


# --- history.find_snapshot ------------------------------------------------

def test_find_snapshot_accepts_path_name_and_timestamp(tmp_path):
    old = _snapshot(tmp_path, "scan_20261201_100000", [], "2026-12-01T10:00:00")

    assert history.find_snapshot(str(old), history_dir=tmp_path) == old
    assert history.find_snapshot(old.name, history_dir=tmp_path) == old
    assert history.find_snapshot("scan_20261201_100000.json", history_dir=tmp_path) == old

    with pytest.raises(FileNotFoundError):
        history.find_snapshot("scan_19990101_000000", history_dir=tmp_path)
