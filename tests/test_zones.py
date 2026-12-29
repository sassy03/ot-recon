import json
import sys

import pytest

from ot_recon import main as main_module
from ot_recon.core import engine as engine_module, zones


CONFIG = {
    "zones": {
        "process": ["192.168.10.0/24"],
        "safety": ["192.168.20.0/28"],
        "dmz": ["192.168.50.0/24"],
    },
    "conduits": [
        {"from": "dmz", "to": "process", "ports": [102]},
    ],
}


def _host(ip, ports=None):
    return {"ip": ip, "ports": ports or []}


def _flow(src, dst, port, transport="tcp", packets=4):
    return {"src": src, "dst": dst, "port": port, "transport": transport, "packets": packets}


# --- policy ---------------------------------------------------------------

def test_load_policy_normalises_zones_and_conduit_ports():

    policy = zones.load_policy({
        "zones": {"process": "192.168.10.0/24", "not-a-network": ["banana"]},
        "conduits": [
            {"from": "dmz", "to": "process", "ports": ["102", "502"]},
            {"from": "dmz"},
            "not a dict",
        ],
    })

    assert list(policy["zones"]) == ["process"]
    assert str(policy["zones"]["process"][0]) == "192.168.10.0/24"
    assert policy["conduits"] == [{"from": "dmz", "to": "process", "ports": {102, 502}}]


def test_load_policy_is_off_without_zones():
    """No zone model configured means no zone column and no new findings."""

    assert zones.load_policy({}) is None
    assert zones.load_policy(None) is None
    assert zones.load_policy({"zones": {}}) is None


def test_most_specific_zone_wins_over_definition_order():

    policy = zones.load_policy({
        "zones": {
            "enterprise": ["10.0.0.0/8"],
            "process": ["10.20.0.0/16"],
        },
    })

    assert zones.zone_of("10.20.4.9", policy) == "process"
    assert zones.zone_of("10.99.4.9", policy) == "enterprise"
    assert zones.zone_of("192.168.1.1", policy) is None
    assert zones.zone_of("nonsense", policy) is None


# --- assignment -----------------------------------------------------------

def test_assign_tags_zone_and_flags_hosts_outside_the_model():

    policy = zones.load_policy(CONFIG)
    hosts = [_host("192.168.10.5"), _host("10.9.9.9")]

    findings = zones.assign(hosts, policy)

    assert [host["zone"] for host in hosts] == ["process", None]
    assert len(findings) == 1
    assert findings[0]["severity"] == "Low"
    assert findings[0]["ip"] == "10.9.9.9"
    assert findings[0]["source"] == "segmentation"


# --- conduit checking -----------------------------------------------------

def test_permitted_conduit_raises_no_finding():

    policy = zones.load_policy(CONFIG)
    result = zones.evaluate(
        [_host("192.168.10.5"), _host("192.168.50.9")],
        policy,
        flows=[_flow("192.168.50.9", "192.168.10.5", 102)],
    )

    assert result["findings"] == []
    assert result["summary"]["violations"] == 0
    assert result["notes"] == []


def test_declared_pair_on_an_undeclared_port_is_high():

    policy = zones.load_policy(CONFIG)
    result = zones.evaluate(
        [_host("192.168.10.5"), _host("192.168.50.9")],
        policy,
        flows=[_flow("192.168.50.9", "192.168.10.5", 502)],
    )

    finding = result["findings"][0]

    assert finding["severity"] == "High"
    assert "dmz -> process on 502/tcp" in finding["finding"]
    assert "no conduit between these zones" not in finding["finding"]
    assert finding["ip"] == "192.168.10.5"
    assert "4 packet(s)" in finding["evidence"]


def test_undeclared_zone_pair_is_critical_and_names_no_conduit():

    policy = zones.load_policy(CONFIG)
    result = zones.evaluate(
        [_host("192.168.10.5"), _host("192.168.20.2")],
        policy,
        flows=[_flow("192.168.20.2", "192.168.10.5", 502)],
    )

    finding = result["findings"][0]

    assert finding["severity"] == "Critical"
    assert "safety -> process" in finding["finding"]
    assert "no conduit between these zones" in finding["finding"]
    assert finding["related_ports"] == [502]


def test_same_zone_and_unzoned_traffic_is_not_a_boundary_crossing():

    policy = zones.load_policy(CONFIG)
    result = zones.evaluate(
        [_host("192.168.10.5"), _host("192.168.10.6"), _host("10.9.9.9")],
        policy,
        flows=[
            _flow("192.168.10.5", "192.168.10.6", 502),
            _flow("10.9.9.9", "192.168.10.5", 502),
            {"src": "192.168.10.5", "dst": "192.168.20.2"},
        ],
    )

    assert result["summary"]["violations"] == 0
    assert [f["finding"] for f in result["findings"]] == [
        "Host is not covered by any configured zone"
    ]


def test_without_flows_the_model_is_reported_unverified_not_passed():

    policy = zones.load_policy(CONFIG)
    result = zones.evaluate([_host("192.168.10.5")], policy)

    assert result["summary"] == {
        "zones": {"process": 1, "safety": 0, "dmz": 0},
        "unzoned": 0,
        "conduits_declared": 1,
        "flows_checked": 0,
        "violations": 0,
    }
    assert result["notes"] and "could not be verified" in result["notes"][0]


def test_evidence_from_a_capture_is_used_verbatim():

    policy = zones.load_policy(CONFIG)
    flow = _flow("192.168.20.2", "192.168.10.5", 502)
    flow["evidence"] = "17 packets 192.168.20.2 -> 192.168.10.5:502/tcp"

    result = zones.evaluate([_host("192.168.10.5"), _host("192.168.20.2")], policy, flows=[flow])

    assert result["findings"][0]["evidence"] == "17 packets 192.168.20.2 -> 192.168.10.5:502/tcp"


def test_annotate_attaches_findings_to_hosts_and_summary_to_context():

    policy = zones.load_policy(CONFIG)
    hosts = [_host("192.168.10.5"), _host("192.168.20.2")]
    scan_ctx = {}

    zones.annotate(hosts, scan_ctx, policy, flows=[_flow("192.168.20.2", "192.168.10.5", 502)])

    assert hosts[0]["zone"] == "process"
    assert [risk["severity"] for risk in hosts[0]["risks"]] == ["Critical"]
    assert "risks" not in hosts[1]
    assert scan_ctx["segmentation"]["violations"] == 1
    assert "segmentation_findings" not in scan_ctx
    assert scan_ctx["segmentation_notes"] == []


def test_annotate_is_a_no_op_without_a_policy():

    hosts = [_host("192.168.10.5")]
    scan_ctx = {}

    assert zones.annotate(hosts, scan_ctx, None) is None
    assert scan_ctx == {}
    assert hosts[0] == {"ip": "192.168.10.5", "ports": []}


# --- active scan wiring ---------------------------------------------------

def test_active_scan_flows_only_cover_open_ports_from_a_zoned_scanner(monkeypatch):

    policy = zones.load_policy(CONFIG)
    monkeypatch.setattr(engine_module, "get_local_ips", lambda: {"192.168.50.9", "10.9.9.9"})

    hosts = [{
        "ip": "192.168.10.5",
        "ports": [
            {"port": 102, "transport": "tcp", "state": "open"},
            {"port": 502, "transport": "tcp", "state": "closed"},
        ],
    }]

    flows = engine_module.reachability_flows(hosts, policy)

    assert [flow["port"] for flow in flows] == [102]
    assert flows[0]["src"] == "192.168.50.9"
    assert flows[0]["dst"] == "192.168.10.5"
    assert "reached 192.168.10.5:102/tcp" in flows[0]["evidence"]


def test_active_scan_invents_no_flows_when_the_scanner_is_unzoned(monkeypatch):

    policy = zones.load_policy(CONFIG)
    monkeypatch.setattr(engine_module, "get_local_ips", lambda: {"10.9.9.9"})

    hosts = [{"ip": "192.168.10.5", "ports": [{"port": 102, "transport": "tcp", "state": "open"}]}]

    assert engine_module.reachability_flows(hosts, policy) == []


# --- surfacing ------------------------------------------------------------

def test_csv_export_carries_the_zone_as_its_own_column(tmp_path):

    from ot_recon.core import exporter

    path = tmp_path / "r.csv"
    exporter.export_csv([_host("192.168.10.5") | {"zone": "process"}], path)

    lines = path.read_text().splitlines()

    assert lines[0].startswith("ip,zone,")
    assert lines[1].split(",")[1] == "process"


def test_csv_export_leaves_the_zone_blank_without_a_policy(tmp_path):

    from ot_recon.core import exporter

    path = tmp_path / "r.csv"
    exporter.export_csv([_host("192.168.10.5")], path)

    assert path.read_text().splitlines()[1].split(",")[1] == ""


def test_html_report_shows_segmentation_only_against_a_zone_model():

    from ot_recon.core.report_html import render_html

    hosts = [_host("192.168.10.5") | {"zone": "process"}]
    segmentation = {
        "zones": {"process": 1}, "unzoned": 0, "conduits_declared": 1,
        "flows_checked": 0, "violations": 0,
    }

    with_policy = render_html(hosts, {"segmentation": segmentation,
                                      "segmentation_notes": ["nothing observed"]})
    without_policy = render_html(hosts, {})

    assert 'id="section-segmentation"' in with_policy
    assert "nothing observed" in with_policy
    assert 'id="section-segmentation"' not in without_policy


# --- CLI ------------------------------------------------------------------

def test_passive_command_reports_segmentation_violations(tmp_path, monkeypatch):
    """A capture crossing zones with no conduit declared ends up in the export."""

    from tests.test_passive import _tcp_frame, _write_pcap

    capture = _write_pcap(tmp_path / "c.pcap", [
        _tcp_frame("192.168.20.2", "192.168.10.5", 52000, 502, b"\x00\x01\x00\x00\x00\x06\x01\x03\x00\x00\x00\x01"),
        _tcp_frame("192.168.10.5", "192.168.20.2", 502, 52000, b"\x00\x01\x00\x00\x00\x05\x01\x03\x02\x00\x00"),
    ])
    config = tmp_path / "site.yaml"
    config.write_text(
        "zones:\n"
        "  process: [\"192.168.10.0/24\"]\n"
        "  safety: [\"192.168.20.0/28\"]\n"
        "conduits: []\n"
    )

    monkeypatch.setattr(engine_module, "OUTPUT_DIR", tmp_path / "output")
    monkeypatch.setattr(sys, "argv", [
        "ot-recon", "passive", "--pcap", str(capture),
        "--config", str(config), "--format", "json", "--no-history",
    ])

    main_module.main()

    report = json.loads(next((tmp_path / "output").glob("report_*.json")).read_text())

    from ot_recon.core import history, topology
    overlay = topology.project(history.migrate_snapshot(report), "report.json")["policy"]
    ids = {risk["finding_id"] for host in report["hosts"] for risk in host["risks"]}
    assert overlay["violations"] >= 1
    assert {r["finding_id"] for r in overlay["rows"] if r["status"] == "violation"} <= ids
    assert report["scan"]["segmentation"]["violations"] >= 1
    assert {host["ip"]: host.get("zone") for host in report["hosts"]} == {
        "192.168.20.2": "safety",
        "192.168.10.5": "process",
    }
    assert any(
        risk["finding"].startswith("Undeclared conduit: safety -> process")
        for host in report["hosts"]
        for risk in host.get("risks", [])
    )
