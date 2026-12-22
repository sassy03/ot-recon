import json
from ot_recon.core import history


def _host(ip, ports=None, vendor=None, model=None, firmware=None, risks=None, severity=None):
    return {
        "ip": ip,
        "ot_ports": ports or [],
        "vendor": vendor,
        "model": model,
        "firmware": firmware,
        "risks": risks or [],
        "risk_severity": severity or "None",
    }


def test_save_and_load_snapshot_roundtrip(tmp_path):
    data = [_host("10.0.0.1")]

    path = history.save_snapshot(data, history_dir=tmp_path)
    assert path.exists()

    loaded = history.load_snapshot(path)
    assert loaded["hosts"] == data
    assert loaded["host_count"] == 1
    assert "timestamp" in loaded


def test_list_snapshots_returns_sorted_oldest_first(tmp_path):
    for name in ["20260101T000000Z.json", "20260103T000000Z.json", "20260102T000000Z.json"]:
        (tmp_path / name).write_text(json.dumps({"hosts": []}))

    result = history.list_snapshots(history_dir=tmp_path)
    assert [p.name for p in result] == [
        "20260101T000000Z.json", "20260102T000000Z.json", "20260103T000000Z.json"
    ]


def test_list_snapshots_empty_dir_returns_empty_list(tmp_path):
    assert history.list_snapshots(history_dir=tmp_path / "does_not_exist") == []


def test_diff_detects_new_and_removed_hosts():
    old_hosts = [_host("10.0.0.1"), _host("10.0.0.2")]
    new_hosts = [_host("10.0.0.1"), _host("10.0.0.3")]

    diff = history.diff_snapshots(old_hosts, new_hosts)

    assert diff["new_hosts"] == ["10.0.0.3"]
    assert diff["removed_hosts"] == ["10.0.0.2"]


def test_diff_detects_new_and_closed_ports():
    old_hosts = [_host("10.0.0.1", ports=[{"port": 80, "state": "open", "transport": "tcp"}])]
    new_hosts = [_host("10.0.0.1", ports=[
        {"port": 80, "state": "closed", "transport": "tcp"},
        {"port": 502, "state": "open", "transport": "tcp"},
    ])]

    diff = history.diff_snapshots(old_hosts, new_hosts)
    change = diff["host_changes"]["10.0.0.1"]

    assert change["new_ports"] == [(502, "tcp")]
    assert change["closed_ports"] == [(80, "tcp")]


def test_diff_detects_vendor_model_firmware_changes():
    old_hosts = [_host("10.0.0.1", vendor="Siemens", model="S7-1500", firmware="1.0.0")]
    new_hosts = [_host("10.0.0.1", vendor="Siemens", model="S7-1500", firmware="2.0.0")]

    diff = history.diff_snapshots(old_hosts, new_hosts)
    change = diff["host_changes"]["10.0.0.1"]

    assert change["firmware_change"] == ("1.0.0", "2.0.0")
    assert "vendor_change" not in change
    assert "model_change" not in change


def test_diff_detects_new_and_resolved_findings():
    finding_a = {"finding": "Modbus exposed", "severity": "High", "cve": None}
    finding_b = {"finding": "SNMP open", "severity": "Medium", "cve": None}

    old_hosts = [_host("10.0.0.1", risks=[finding_a])]
    new_hosts = [_host("10.0.0.1", risks=[finding_b])]

    diff = history.diff_snapshots(old_hosts, new_hosts)
    change = diff["host_changes"]["10.0.0.1"]

    assert change["new_findings"] == [finding_b]
    assert change["resolved_findings"] == [finding_a]


def test_diff_detects_severity_change():
    old_hosts = [_host("10.0.0.1", severity="Low")]
    new_hosts = [_host("10.0.0.1", severity="Critical")]

    diff = history.diff_snapshots(old_hosts, new_hosts)
    change = diff["host_changes"]["10.0.0.1"]

    assert change["severity_change"] == ("Low", "Critical")


def test_diff_unchanged_host_is_omitted():
    old_hosts = [_host("10.0.0.1", vendor="Siemens")]
    new_hosts = [_host("10.0.0.1", vendor="Siemens")]

    diff = history.diff_snapshots(old_hosts, new_hosts)

    assert diff["host_changes"] == {}
    assert diff["new_hosts"] == []
    assert diff["removed_hosts"] == []


def test_diff_no_changes_at_all_produces_empty_diff():
    hosts = [_host("10.0.0.1"), _host("10.0.0.2")]
    diff = history.diff_snapshots(hosts, hosts)

    assert diff == {"new_hosts": [], "removed_hosts": [], "host_changes": {}}


def test_snapshot_stores_scan_meta_when_given(tmp_path):
    from ot_recon.core import history
    path = history.save_snapshot([{"ip": "10.0.0.1"}], history_dir=tmp_path,
                                 meta={"profile": {"name": "safe"}, "target": "10.0.0.0/24"})
    snap = history.load_snapshot(path)
    assert snap["scan"]["profile"]["name"] == "safe"
    assert snap["hosts"] == [{"ip": "10.0.0.1"}]


def test_snapshot_without_meta_has_no_scan_key(tmp_path):
    from ot_recon.core import history
    snap = history.load_snapshot(history.save_snapshot([], history_dir=tmp_path))
    assert "scan" not in snap


def test_snapshots_in_same_second_do_not_overwrite(tmp_path, monkeypatch):
    monkeypatch.setattr(history, "_now_ts", lambda: "20260101_120000")

    first = history.save_snapshot([_host("10.0.0.1")], history_dir=tmp_path)
    second = history.save_snapshot([_host("10.0.0.2")], history_dir=tmp_path)

    assert first != second
    assert first.exists() and second.exists()
    assert first.name == "20260101_120000.json"
    assert second.name == "20260101_120000_0001.json"
    assert history.load_snapshot(first)["hosts"][0]["ip"] == "10.0.0.1"
    assert history.load_snapshot(second)["hosts"][0]["ip"] == "10.0.0.2"
    assert history.list_snapshots(history_dir=tmp_path) == [first, second]


def test_snapshot_records_schema_version(tmp_path):
    path = history.save_snapshot([], history_dir=tmp_path)
    assert history.load_snapshot(path)["schema_version"] == history.SCHEMA_VERSION


def test_legacy_snapshot_without_schema_version_loads_as_zero(tmp_path):
    path = tmp_path / "20250101_000000.json"
    path.write_text(json.dumps({"timestamp": "20250101_000000", "hosts": []}))
    assert history.load_snapshot(path)["schema_version"] == history.LEGACY_SCHEMA_VERSION
    assert history.LEGACY_SCHEMA_VERSION == 0


def test_keep_snapshots_prunes_oldest_after_save(tmp_path, monkeypatch):
    stamps = iter(["20260101_000001", "20260101_000002", "20260101_000003"])
    monkeypatch.setattr(history, "_now_ts", lambda: next(stamps))

    first = history.save_snapshot([_host("10.0.0.1")], history_dir=tmp_path)
    second = history.save_snapshot([_host("10.0.0.2")], history_dir=tmp_path)
    third = history.save_snapshot([_host("10.0.0.3")], history_dir=tmp_path, keep=2)

    assert not first.exists()
    assert second.exists() and third.exists()
    assert history.list_snapshots(history_dir=tmp_path) == [second, third]


def test_retention_does_not_reuse_older_name_in_same_second(tmp_path, monkeypatch):
    monkeypatch.setattr(history, "_now_ts", lambda: "20260601_102000")
    for _ in range(3):
        latest = history.save_snapshot([], history_dir=tmp_path, keep=1)
    assert latest.name == "20260601_102000_0002.json"
    assert history.list_snapshots(tmp_path) == [latest]
