import csv
import json
from copy import deepcopy

import pytest

from ot_recon import main
from ot_recon.core import assets, components, engine, exporter, history, jobs, report_html, reporter, vendors


def controller(**extra):
    host = {"ip": "192.0.2.7", "vendor": vendors.BR_CONFIRMED, "type": "PLC", "risks": [],
            "serial_number": "001", "ot_ports": [],
            "evidence": ["System Diagnostics Manager (SDM) on port 80", "mapp View on port 81",
                         "mapp Cockpit on port 8084", "BR-Info Title: CPU Example AR 99.0"]}
    return {**host, **extra}


def index(host):
    return {row["id"]: row for row in components.inventory(host)["items"]}


def test_existing_service_signatures_are_presence_only():
    host = controller(firmware="3.10")
    original = deepcopy(host)
    data = components.view(host)
    assert host == original
    assert components.view(data) == data
    assert set(index(host)) == {"br.sdm", "br.mapp-view", "br.mapp-cockpit"}
    assert "Automation Runtime version" in data["component_inventory"]["unresolved"]
    assert "99.0" not in json.dumps(data["component_inventory"])
    assert components.inventory(controller(vendor=vendors.BR_UNCONFIRMED)) is None
    assert components.inventory(controller(evidence=["BR-Info Title: mapp View"]))["items"] == []


def test_component_versions_and_sources_do_not_replace_host_values():
    host = controller(br={"cpu": {"model": "Example", "firmware": "01.02", "serial_number": "0001"},
                          "automation_runtime": {"version": "Q4.93", "build": "042"},
                          "hardware_revision": "B"}, firmware="legacy")
    items = index(host)
    assert items["br.ar"]["fields"]["version"] == "Q4.93"
    assert items["br.ar"]["fields"]["build"] == "042"
    assert items["cpu"]["fields"]["serial_number"] == "0001"
    assert items["cpu"]["fields"]["firmware"] == "01.02"
    assert items["cpu"]["fields"]["hardware_revision"] == "B"
    assert components.inventory(host)["unresolved"] == []
    assert components.view(host)["firmware"] == "legacy"
    assert "model" not in host


def test_distinct_modules_conflicts_and_stable_order():
    modules = [{"slot": 0, "model": "A", "firmware": "01"}, {"slot": 1, "firmware": "02"},
               {"slot": 0, "firmware": "03"}, {"slot": False, "firmware": "bad"}]
    host = {"chassis_modules": modules, "s7_installed_firmware": "4", "s7_bootloader": "5"}
    first = components.inventory(host)
    modules.reverse()
    assert first == components.inventory(host)
    items = index(host)
    assert items["cpu"]["fields"] == {"firmware": "4"}
    assert items["cpu.bootloader"]["fields"] == {"version": "5"}
    assert items["slot.0"]["fields"] == {"model": "A"}
    assert items["slot.0"]["conflicts"] == {"firmware": ["01", "03"]}
    assert items["slot.1"]["fields"]["firmware"] == "02"


def test_bounded_generic_input_and_conflict_handling():
    row = {"kind": "runtime", "id": "br.ar", "source": "record", "fields": {"version": "6.1", "secret": "x"}}
    host = controller(component_observations=[row, row], br={"automation_runtime": {"version": "6.2"}})
    item = index(host)["br.ar"]
    assert len(item["sources"]) == 2 and "secret" not in json.dumps(item)
    assert "version" not in item["fields"]
    assert item["conflicts"]["version"] == ["6.1", "6.2"]
    assert "Automation Runtime version" in components.inventory(host)["unresolved"]
    assert not list(components.changes(components.view(host), components.view(controller(component_observations=[row]))))
    assert components.inventory({"component_observations": [row] * 257})["truncated"]
    assert components.inventory({"component_observations": [None, {}, dict(row, id="bad id")]}) is None


def test_observed_endpoint_only_and_malformed_projection():
    host = {"identity_evidence": {"model": [{"kind": "inferred", "source": "x", "value": "guess"}],
                                  "firmware": [{"kind": "observed", "source": "passive", "value": "01"}]},
            "component_inventory": {"version": 1, "items": [{}]}}
    assert index(host)["endpoint"]["fields"] == {"firmware": "01"}
    assert index(host)["endpoint"]["sources"][0]["source"] == "passive"


def test_registry_replay_and_runtime_change(tmp_path):
    def ingest(name, version):
        host = controller(br={"automation_runtime": {"version": version}})
        path = tmp_path / name
        path.write_text(json.dumps({"hosts": [host]}))
        before = path.read_bytes()
        result = assets.ingest("line", path)
        assert assets.ingest("line", path)["replay"]
        assert path.read_bytes() == before
        return result["observations"][0]["asset"]

    identifier = ingest("one.json", "6.1")
    assert ingest("two.json", "6.2") == identifier
    result = assets.inspect("line", "timeline", identifier)
    event, = result["timeline"][-1]["events"]
    assert event == {"kind": "component_changed", "component_kind": "runtime", "component": "br.ar",
                     "field": "version", "before": "6.1", "after": "6.2"}
    assert "br.ar" in report_html.render_asset_timeline(result)
    assert not list(components.changes(result["timeline"][0]["evidence"], components.view(controller())))


def test_report_projections_and_escaping(tmp_path, capsys):
    host = controller(br={"cpu": {"model": "<img src=x>"}})
    expected = components.inventory(host)
    exporter.export_json([host], tmp_path / "test.json")
    exporter.export_csv([host], tmp_path / "test.csv")
    assert json.loads((tmp_path / "test.json").read_text())["hosts"][0]["component_inventory"] == expected
    with (tmp_path / "test.csv").open() as stream:
        assert json.loads(next(csv.DictReader(stream))["component_inventory"]) == expected
    reporter.generate_report([host])
    assert "br.sdm" in capsys.readouterr().out
    source = history.save_snapshot([host])
    before = source.read_bytes()
    args = main.build_parser().parse_args(["report", "--snapshot", str(source), "--no-diff"])
    job = engine.report_job(args, jobs.Job("report"))
    assert job.data["component_hosts"][0]["component_inventory"] == expected
    html = (engine.OUTPUT_DIR / "report.html").read_text(encoding="utf-8")
    assert "<img src=x>" not in html and "&lt;img src=x&gt;" in html and "br.sdm" in html
    assert source.read_bytes() == before


def test_snapshot_explorer_derives_components_from_existing_evidence():
    pytest.importorskip("flask")
    from ot_recon.webapp.api import create_app
    source = history.save_snapshot([controller()])
    client = create_app("test").test_client()
    response = client.get("/api/dashboard/inventory", query_string={"name": source.name},
                          headers={"X-OT-Token": "test"})
    host, = response.json["hosts"]
    assert host["component_inventory"] == components.inventory(controller())
    assert "evidence" not in host


@pytest.mark.parametrize("mode", ["active", "passive"])
def test_shared_finish_persists_components_without_additional_files(mode):
    args = main.build_parser().parse_args(["scan", "192.0.2.7", "--format", "json"])
    config = {"output": {"format": "json", "outfile": None}}
    result = engine._finish_inventory([controller()], {"mode": mode}, config, args, jobs.Job("scan"), None)
    host, = result.data["hosts"]
    assert host["component_inventory"] == components.inventory(controller())
    path, = history.list_snapshots()
    saved, = history.load_current_snapshot(path)["hosts"]
    assert saved["component_inventory"] == host["component_inventory"]
    assert "firmware" not in saved and "model" not in saved
