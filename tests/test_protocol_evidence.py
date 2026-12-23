"""Offline regression fixtures for reportable protocol metadata."""
import json
from unittest.mock import patch

import pytest

from ot_recon.core import fingerprinter, history, lifecycle, passive, protocol_evidence as evidence
from ot_recon.core.protocols import cip, modbus, s7
from ot_recon.core.reconciliation import reconcile
from tests.test_passive import _enip_list_identity
from tests.test_protocols import (_modbus_device_id_response, _RecordingSock,
                                  _s7_component_record, _s7_userdata_reply)

IP = "192.0.2.33"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def blocked(*args, **kwargs):
        pytest.fail("unexpected device or runner call")
    monkeypatch.setattr(fingerprinter.runner, "run", blocked)
    monkeypatch.setattr("socket.create_connection", blocked)


def packet(payload, port=502, timestamp=5, interface=(1, 0)):
    return {"src": IP, "sport": port, "transport": "tcp" if port == 502 else "udp",
            "payload": payload, "ts": timestamp, "capture_interface": interface}


def active(protocol, port):
    return fingerprinter._fingerprint_host(
        {"ip": IP, "ot_ports": [{"port": port, "protocol": protocol}]}, deep_inspection=True)


def pair():
    response = _modbus_device_id_response([(0, b"Example"), (1, b"0004"),
                                           (4, b"Family"), (5, b"Model")])
    with patch("socket.create_connection", return_value=_RecordingSock(response)):
        first = active("Modbus", 502)
    second, = passive.analyse([packet(response)])
    return first, second


def test_modbus_fields_are_independent_of_legacy_selection():
    first, second = pair()
    assert (first["model"], second["model"]) == ("0004", "Model")
    for host in (first, second):
        row, = host["protocol_evidence"]["Modbus"]["observations"]
        assert row["fields"] == {"vendor": "Example", "product_code": "0004",
                                 "product_name": "Family", "model": "Model"}
    assert "model_change" not in history.diff_snapshots([first], [second])["host_changes"].get(IP, {})
    assert list(reconcile([(1, IP, first)], {IP: second}))[0][2] == "insufficient_identity"
    events = list(lifecycle.transitions([{"ip": IP, "evidence": h} for h in (first, second)]))
    assert not any(e.get("field") == "model" for e in events[-1]["events"])
    second["protocol_evidence"]["Modbus"]["observations"][0]["fields"]["product_code"] = "0005"
    assert list(reconcile([(1, IP, first)], {IP: second}))[0][2] == "possible_replacement"


def test_label_equivalence_requires_uncontested_modbus_source():
    first, second = pair()
    assert evidence.same_modbus_product(second, first)
    assert not evidence.same_modbus_product(first, dict(second, protocol_evidence={}))
    assert not evidence.same_modbus_product(first, dict(second, identity_conflicts={"model": ["X", "Y"]}))
    second["identity_evidence"]["model"][0]["source"] = "native-cip-identity"
    assert not evidence.same_modbus_product(first, second)


def test_product_name_fallback_is_not_a_reported_model():
    response = _modbus_device_id_response([(0, b"Example"), (4, b"Family")])
    with patch("socket.create_connection", return_value=_RecordingSock(response)):
        host = active("Modbus", 502)
    assert host["model"] == "Family"
    assert "model" not in host["protocol_evidence"]["Modbus"]["observations"][0]["fields"]


def test_cip_unknown_ids_slot_zero_and_repeated_observations():
    endpoint = {"vendor_id": 65535, "vendor": "Vendor 65535", "product_code": 0,
                "device_type_id": 65534, "device_type": "Type 65534", "model": "Parent",
                "product_name": "Parent"}
    slot = dict(endpoint, slot=0, vendor_id=0, product_code=11, model="Child", product_name="Child")
    with patch.object(cip, "query_cip_identity", return_value=endpoint), \
         patch.object(cip, "should_walk_backplane", return_value=True), \
         patch.object(cip, "walk_backplane", return_value={"modules": [slot], "slot_status": {0: "module"}}):
        host = active("EtherNet/IP", 44818)
    parent, child = host["protocol_evidence"]["CIP"]["observations"]
    assert parent["fields"]["product_code"] == 0 and "slot" not in parent
    assert child["slot"] == 0 and child["fields"]["vendor_id"] == 0
    assert host["model"] == "Parent" and not host["identity_conflicts"]
    assert not host["protocol_evidence"]["CIP"]["counts"]["conflicting"]
    payload = _enip_list_identity()
    h, = passive.analyse([packet(payload, 44818, t) for t in [20, 5]] +
                         [packet(payload, 44818, 21, (2, 0))])
    row, other = h["protocol_evidence"]["CIP"]["observations"]
    assert row["count"] == 2 and row["first_seen"] < row["last_seen"]
    assert row["section"] == 1 and other["section"] == 2
    assert row["fields"]["product_code"] == 48


def test_s7_component_source_repetition_and_privacy():
    records = [_s7_component_record(k, v) for k, v in [
        (1, "System"), (1, "System"), (2, "Module"), (7, "Type"),
        (3, "PRIVATE PLANT"), (11, "PRIVATE LOCATION")]]
    values = {"mlfb": "Order", "mlfb_record_id": "0x0006", "vendor": "Siemens"}
    assert s7._parse_szl_001c(_s7_userdata_reply(0x001C, 0, 34, records), values)
    with patch.object(s7, "query_s7_info", return_value=values):
        host = active("S7", 102)
    rows = host["protocol_evidence"]["S7"]["observations"]
    assert rows[0]["fields"]["mlfb_record_id"] == "0x0006"
    assert rows[1]["source"].endswith("0x001C:0x0001") and rows[1]["count"] == 2
    assert rows[2]["fields"] == {"module_name": "Module"}
    assert rows[3]["fields"] == {"module_type": "Type"}
    assert host["component_name"] == "System" and "PRIVATE" not in json.dumps(host)


def test_rejected_replies_have_bounded_outcomes_without_identity():
    valid = _modbus_device_id_response([(0, b"Acme"), (1, b"123")])
    duplicate = _modbus_device_id_response([(0, b"Acme"), (0, b"Other")])
    unsupported = _modbus_device_id_response([(99, b"Private")])
    absent = valid[:7] + b"\x03\x00\x00"
    host, = passive.analyse([packet(v) for v in [valid[:-1], duplicate, unsupported, absent]])
    entry = host["protocol_evidence"]["Modbus"]
    assert entry["counts"] == dict(observed=0, absent=1, conflicting=1, unsupported=1, incomplete=1, overflow=0)
    assert not host["identity_evidence"] and not host["vendor"]
    assert "Private" not in json.dumps(host)
    assert not modbus.decode_device_id(valid[:-1])
    for i in range(evidence.MAX_ROWS + 2):
        evidence.record(host, "Modbus", {"product_code": str(i)}, "fixture")
    assert len(entry["observations"]) == evidence.MAX_ROWS and entry["counts"]["overflow"] == 2
    assert entry["observations"][1]["conflicting_fields"] == ["product_code"]


def test_partial_records_never_supply_identity():
    payload = _enip_list_identity()[30:-2]
    assert not cip.parse_identity_item(payload, has_encap_header=True)
    data = bytearray(_s7_userdata_reply(0x001C, 0, 34, [_s7_component_record(1, "Name")]))
    data[-35] = 2
    result = {}
    assert not s7._parse_szl_001c(data, result) and not result
    assert s7._szl_reply_diagnostic(data)["status"] == "incomplete"



def test_modbus_continuation_is_incomplete_in_both_paths():
    payload = bytearray(_modbus_device_id_response([(0, b"Example"), (1, b"0004")]))
    payload[11] = 255
    with patch("socket.create_connection", return_value=_RecordingSock(bytes(payload))):
        first = active("Modbus", 502)
    second, = passive.analyse([packet(bytes(payload))])
    for host in (first, second):
        assert not host["identity_evidence"]
        assert host["protocol_evidence"]["Modbus"]["counts"]["incomplete"] == 1


def test_different_labels_do_not_mask_serial_changes():
    first, second = pair()
    first["serial_number"], second["serial_number"] = "001", "002"
    assert list(reconcile([(1, IP, first)], {IP: second}))[0][2] == "possible_replacement"

