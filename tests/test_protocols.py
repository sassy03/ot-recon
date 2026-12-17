# tests/test_protocols.py
#
# Comprehensive tests for native OT protocol clients (CIP, S7comm, Modbus TCP).

import struct
from unittest.mock import patch, MagicMock

from ot_recon.core.protocols import cip, s7, modbus


class _StreamSock:
    """Minimal socket double that hands out a byte stream in recv(n) slices."""

    def __init__(self, data):
        self._data = bytes(data)

    def settimeout(self, timeout):
        pass

    def sendall(self, data):
        pass

    def recv(self, n):
        chunk, self._data = self._data[:n], self._data[n:]
        return chunk

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


# =====================================================================
# CIP / EtherNet/IP Tests
# =====================================================================

def test_cip_parse_identity_item_valid():
    # Construct raw CIP Identity Object payload
    # vendor_id=1 (Rockwell), device_type=0x0E (PLC), prod_code=100, rev=32.11, status=0x0060, serial=0x12345678
    # name="1756-L73"
    encap_sockaddr = b"\x01\x00" + (b"\x00" * 16)
    name_bytes = b"1756-L73"
    ident_body = struct.pack(
        "<HHHBBHI",
        1,       # Rockwell
        0x0E,    # PLC
        100,     # Product code
        32, 11,  # Rev 32.11
        0x0060,  # Status
        0x12345678,
    ) + bytes([len(name_bytes)]) + name_bytes + bytes([0x03])  # State 0x03

    parsed = cip.parse_identity_item(encap_sockaddr + ident_body, has_encap_header=True)
    assert parsed["vendor"] == "Rockwell Automation/Allen-Bradley"
    assert parsed["device_type"] == "Programmable Logic Controller"
    assert parsed["model"] == "1756-L73"
    assert parsed["firmware"] == "32.11"
    assert parsed["serial_number"] == "12345678"
    assert parsed["state"] == 3


def test_cip_parse_identity_item_keyswitch_and_device_state():
    name_bytes = b"1756-L83E/B"
    ident_body = struct.pack(
        "<HHHBBHI",
        1, 0x0E, 166, 32, 11, 0x3060, 0x12345678,
    ) + bytes([len(name_bytes)]) + name_bytes + bytes([0x03])

    parsed = cip.parse_identity_item(ident_body, has_encap_header=False)

    assert parsed["keyswitch"] == "REMOTE RUN"
    assert parsed["device_state"] == "Operational"
    assert parsed["status_hex"] == "0x3060"


def test_cip_parse_identity_item_too_short():
    assert cip.parse_identity_item(b"\x00" * 5) == {}


def test_cip_query_identity_success():
    name_bytes = b"1756-EN2T"
    ident_body = struct.pack(
        "<HHHBBHI",
        1, 0x0C, 50, 5, 8, 0x0020, 0xAABBCCDD
    ) + bytes([len(name_bytes)]) + name_bytes

    # Encapsulation ListIdentity response: 24 bytes header + item_count (1) + item type (2) + item len (2) + item body
    item_payload = b"\x01\x00" + (b"\x00" * 16) + ident_body
    resp_body = struct.pack("<HHH", 1, 0x000C, len(item_payload)) + item_payload
    encap_hdr = struct.pack("<HHII8sI", 0x0063, len(resp_body), 0, 0, b"OT-RECON", 0)
    fake_socket_data = encap_hdr + resp_body

    with patch("socket.create_connection", return_value=_StreamSock(fake_socket_data)):
        res = cip.query_cip_identity("10.0.0.1")

    assert res["vendor"] == "Rockwell Automation/Allen-Bradley"
    assert res["device_type"] == "Communications Adapter"
    assert res["model"] == "1756-EN2T"
    assert res["firmware"] == "5.08"


def test_cip_scan_backplane_discovers_slots():
    # 1. RegisterSession response
    reg_resp = struct.pack("<HHII8sI", 0x0065, 4, 0x1234, 0, b"OT-RECON", 0) + struct.pack("<HH", 1, 0)

    # 2. Slot 0 response (Controller: 1756-L72)
    name0 = b"1756-L72"
    attr0 = struct.pack("<HHHBBHI", 1, 0x0E, 99, 30, 2, 0x0060, 0x11112222) + bytes([len(name0)]) + name0
    cip_reply0 = bytes([0x81, 0x00, 0x00, 0x00]) + attr0
    encap_body0 = struct.pack("<IHHHHHH", 0, 10, 2, 0, 0, 0x00B2, len(cip_reply0)) + cip_reply0
    encap_hdr0 = struct.pack("<HHII8sI", 0x006F, len(encap_body0), 0x1234, 0, b"OT-RECON", 0)
    slot0_resp = encap_hdr0 + encap_body0

    # 3. Slot 1 response (empty slot: generic status 0x05)
    cip_reply1 = bytes([0x81, 0x00, 0x05, 0x00])
    encap_body1 = struct.pack("<IHHHHHH", 0, 10, 2, 0, 0, 0x00B2, len(cip_reply1)) + cip_reply1
    encap_hdr1 = struct.pack("<HHII8sI", 0x006F, len(encap_body1), 0x1234, 0, b"OT-RECON", 0)
    slot1_resp = encap_hdr1 + encap_body1

    stream = reg_resp + slot0_resp + slot1_resp
    with patch("socket.create_connection", return_value=_StreamSock(stream)):
        modules = cip.scan_cip_backplane("10.0.0.1", max_slots=2)

    assert len(modules) == 1
    assert modules[0]["slot"] == 0
    assert modules[0]["model"] == "1756-L72"
    assert modules[0]["device_type"] == "Programmable Logic Controller"


# =====================================================================
# Siemens S7comm Tests
# =====================================================================

def test_s7_build_packets():
    cr = s7._build_tpkt_cotp_cr(rack=0, slot=1)
    assert cr[0] == 0x03  # TPKT version 3
    assert len(cr) == 4 + 18  # 4 TPKT + 18 COTP

    setup = s7._build_s7_setup_comm()
    assert b"\x32\x01" in setup  # S7comm Job

    szl = s7._build_s7_read_szl(0x0011)
    assert b"\x32\x07" in szl  # S7comm Userdata


def test_s7_query_info_success():
    mock_sock = MagicMock()
    mock_sock.__enter__.return_value = mock_sock

    # 1. COTP CC (total len 7 = 4 + 3)
    cotp_cc = struct.pack(">BBH", 3, 0, 7) + bytes([2, 0xD0, 0x00])

    # 2. S7 Setup response (total len 25 = 4 + 3 + 18)
    setup_ack = struct.pack(">BBH", 3, 0, 25) + bytes([2, 0xF0, 0x80]) + (b"\x32\x03" + b"\x00" * 16)

    # 3. SZL 0x0011 response with 6ES7 511-1AK02-0AB0
    szl_data = (
        b"\x00" * 30 +
        b"6ES7 511-1AK02-0AB0 " +
        bytes([2, 9, 3, 0])  # FW 2.9.3
    )
    szl_resp = struct.pack(">BBH", 3, 0, 4 + len(szl_data)) + szl_data

    # 4. SZL 0x001C response with Project Name
    szl_1c = b"\x00" * 32 + b"Plant_Line_01_PLC               "
    szl_1c_resp = struct.pack(">BBH", 3, 0, 4 + len(szl_1c)) + szl_1c

    # 5. SZL 0x0132 response (Protection 1 = Open, Keyswitch 3 = REM-RUN)
    szl_132 = b"\x00" * 34 + bytes([1, 3]) + b"\x00" * 10
    szl_132_resp = struct.pack(">BBH", 3, 0, 4 + len(szl_132)) + szl_132

    # Provide chunks to _recv_tpkt: hdr first then payload
    mock_sock.recv.side_effect = [
        cotp_cc[:4], cotp_cc[4:],
        setup_ack[:4], setup_ack[4:],
        szl_resp[:4], szl_resp[4:],
        szl_1c_resp[:4], szl_1c_resp[4:],
        szl_132_resp[:4], szl_132_resp[4:],
    ]

    with patch("socket.create_connection", return_value=mock_sock):
        info = s7.query_s7_info("10.0.0.1")

    # These frames are not valid S7 replies (data at arbitrary offsets).
    # The old byte-scanning parser invented keyswitch/protection values from
    # them; the structural parser must reject them and identify nothing.
    assert info == {}


# =====================================================================
# S7comm identification journey
# =====================================================================

_S7_COTP_DT = bytes([0x02, 0xF0, 0x80])


def _s7_frame(payload):
    return struct.pack(">BBH", 0x03, 0x00, 4 + len(payload)) + payload


def _s7_connection_confirm():
    return _s7_frame(bytes([0x02, 0xD0, 0x00]))


def _s7_setup_comm_ack():
    header = (b"\x32\x03" + b"\x00\x00" + struct.pack(">H", 1)
              + struct.pack(">HH", 8, 0) + b"\x00\x00")
    params = struct.pack(">BBHHH", 0xF0, 0x00, 1, 1, 480)
    return _s7_frame(_S7_COTP_DT + header + params)


def _s7_userdata_reply(szl_id, szl_index, rec_len, records):
    param = b"\x00\x01\x12" + bytes([4]) + b"\x12\x44\x01" + b"\x00\x00\x00" + b"\x00\x00"
    octets = 8 + len(records) * rec_len
    data = (b"\xff\x09" + struct.pack(">H", octets)
            + struct.pack(">HHH", szl_id, szl_index, rec_len)
            + struct.pack(">H", len(records)) + b"".join(records))
    header = (b"\x32\x07" + b"\x00\x00" + struct.pack(">H", 2)
              + struct.pack(">HH", len(param), len(data)))
    return _s7_frame(_S7_COTP_DT + header + param + data)


def _s7_module_record(record_id, order_number):
    body = order_number.encode().ljust(20, b" ")[:20]
    return struct.pack(">H", record_id) + body + b"\x00\x00" + b"V" + bytes([3, 2, 10])


def _s7_component_record(index, text):
    return struct.pack(">H", index) + text.encode().ljust(32, b" ")[:32]


def _s7_protection_record(index, sch_schal, sch_par, sch_rel, bart_sch):
    return struct.pack(">HHHHH", index, sch_schal, sch_par, sch_rel, bart_sch) + b"\x00\x00"


def _s7_current_protection_record(index, current):
    return struct.pack(">4H", index, 0, 0, current) + b"\x00" * 32


def _s7_mode_transition_record(event_id, mode):
    return struct.pack(">H", event_id) + bytes([0x00, mode]) + b"\x00" * 16


def test_s7_identifies_s7_300_module_component_and_protection():
    stream = (
        _s7_connection_confirm()
        + _s7_setup_comm_ack()
        + _s7_userdata_reply(0x0011, 0, 28, [
            _s7_module_record(0x0001, "6ES7 315-2AG10-0AB0"),
            _s7_module_record(0x0006, "6ES7 315-2AG10-0AB0"),
            _s7_module_record(0x0007, "CPU 315-2 DP"),
        ])
        + _s7_userdata_reply(0x001C, 0, 34, [
            _s7_component_record(0x0001, "LINE1_PLC"),
            _s7_component_record(0x0005, "S C-AB1234"),
        ])
        + _s7_userdata_reply(0x0424, 0, 20, [_s7_mode_transition_record(0x4101, 0x28)])
        + _s7_userdata_reply(0x0232, 4, 40, [_s7_current_protection_record(4, 1)])
        + _s7_userdata_reply(0x0132, 4, 12, [_s7_protection_record(4, 1, 0, 1, 2)])
    )

    with patch("socket.create_connection", return_value=_StreamSock(stream)):
        info = s7.query_s7_info("10.0.0.1", slots=(2,))

    assert info["vendor"] == "Siemens"
    assert info["mlfb"] == "6ES7 315-2AG10-0AB0"
    assert info["model"] == "6ES7 315-2AG10-0AB0"
    assert info["model_family"] == "S7-300"
    assert info["basic_hardware_order_number"] == "6ES7 315-2AG10-0AB0"
    assert info["firmware"] == "V3.2.10"
    assert info["component_name"] == "LINE1_PLC"
    assert info["serial_number"] == "S C-AB1234"
    assert info["keyswitch_mode"] == "RUN-P"
    assert info["cpu_state"] == "RUN"
    assert info["protection_level"] == "Level 1 (No Protection / Open)"
    assert info["protection_level_num"] == 1
    assert (info["rack"], info["slot"]) == (0, 2)
    assert info["szl_status"] == {"0x0011": "ok", "0x001C": "ok",
                                 "0x0424": "ok", "0x0232": "ok", "0x0132": "ok"}
    assert info["requests"] == 7


def test_s7_bench_1515_reads_mode_transition_not_selector_position():
    stream = (
        _s7_connection_confirm()
        + _s7_setup_comm_ack()
        + _s7_userdata_reply(0x0011, 0, 28, [
            _s7_module_record(0x0001, "6ES7 515-2AM01-0AB0"),
            _s7_module_record(0x0007, "CPU 1515-2 PN"),
        ])
        + _s7_userdata_reply(0x001C, 0, 34, [_s7_component_record(0x0001, "LINE2_PLC")])
        + _s7_userdata_reply(0x0424, 0, 20, [_s7_mode_transition_record(0x4101, 0x28)])
        + _s7_userdata_reply(0x0232, 4, 40, [_s7_current_protection_record(4, 2)])
    )

    with patch("socket.create_connection", return_value=_StreamSock(stream)):
        info = s7.query_s7_info("10.0.0.1", slots=(1,))

    assert info["model_family"] == "S7-1500"
    assert info["szl_status"]["0x0132"] == "not_attempted"
    assert info["szl_status"]["0x0424"] == "ok"
    assert info["szl_status"]["0x0232"] == "ok"

    transition = info["operating_mode_transition"]
    assert transition["event_id"] == "0x4101"
    assert transition["mode_byte"] == "0x28"
    assert transition["requested_mode"]["label"] == "RUN"
    assert transition["previous_mode"]["label"] == "STOP (memory reset)"

    assert info["current_protection"]["raw_code"] == 2
    assert info["current_protection"]["status"] == "reported"
    assert info["cpu_state"] == "RUN"
    assert info["protection_level"] == "Level 2 (Write Protected)"
    # A 1500 has no mode selector, so no keyswitch position is invented.
    assert info["keyswitch_mode"] is None


def test_s7_1500_other_model_reads_state_and_protection():
    stream = (
        _s7_connection_confirm()
        + _s7_setup_comm_ack()
        + _s7_userdata_reply(0x0011, 0, 28, [
            _s7_module_record(0x0001, "6ES7 512-1AK02-0AB0"),
            _s7_module_record(0x0007, "CPU 1512C-1 PN"),
        ])
        + _s7_userdata_reply(0x001C, 0, 34, [_s7_component_record(0x0001, "LINE3_PLC")])
        + _s7_userdata_reply(0x0424, 0, 20, [_s7_mode_transition_record(0x4201, 0x83)])
        + _s7_userdata_reply(0x0232, 4, 40, [_s7_current_protection_record(4, 1)])
    )

    with patch("socket.create_connection", return_value=_StreamSock(stream)):
        info = s7.query_s7_info("10.0.0.1", slots=(1,))

    assert info["model_family"] == "S7-1500"
    assert info["szl_status"]["0x0132"] == "not_attempted"
    assert info["cpu_state"] == "STOP"
    assert info["protection_level"] == "Level 1 (No Protection / Open)"


def test_s7_reply_diagnostic_refusal_is_explained_not_guessed():
    refused = bytearray(_s7_userdata_reply(0x0011, 0, 28, [_s7_module_record(0x0001, "x")]))
    refused[27:29] = b"\x00\x05"          # userdata error in the response parameters
    assert s7._szl_reply_diagnostic(bytes(refused)) == {
        "status": "refused", "userdata_error": "0x0005"}

    bad_return = bytearray(_s7_userdata_reply(0x0011, 0, 28, [_s7_module_record(0x0001, "x")]))
    bad_return[29] = 0x0A                 # data transport header status byte
    assert s7._szl_reply_diagnostic(bytes(bad_return)) == {
        "status": "refused", "return_code": "0x0A"}

    assert s7._szl_reply_diagnostic(b"\x03\x00\x00\x07\x02\xd0\x00") == {
        "status": "unrecognized_reply"}


def test_s7_remote_programmable_modes():
    assert s7.is_remote_programmable("RUN-P")
    assert s7.is_remote_programmable("REMOTE RUN")   # pre-1.4 wording
    assert not s7.is_remote_programmable("STOP")
    assert not s7.is_remote_programmable(None)


# =====================================================================
# Modbus TCP Tests
# =====================================================================

class _RecordingSock(_StreamSock):
    """_StreamSock that also captures what the client transmitted."""

    def __init__(self, data):
        super().__init__(data)
        self.sent = b""

    def sendall(self, data):
        self.sent += bytes(data)


def _modbus_device_id_response(objects, unit_id=1, proto=0):
    """Build a Function Code 43 / MEI 14 Read Device Identification reply."""
    pdu = bytes([0x2B, 0x0E, 0x01, 0x83, 0x00, 0x00, len(objects)])
    for obj_id, value in objects:
        pdu += bytes([obj_id, len(value)]) + value
    return struct.pack(">HHHB", 1, proto, 1 + len(pdu), unit_id) + pdu


def test_modbus_query_device_id_parses_objects():
    objects = [
        (0x00, b"Schneider Electric"),
        (0x01, b"TM221CE16R"),
        (0x02, b"V1.4.0"),
        (0x04, b"Modicon M221"),
    ]
    sock = _RecordingSock(_modbus_device_id_response(objects))

    with patch("socket.create_connection", return_value=sock):
        info = modbus.query_modbus_device_id("10.0.0.1")

    assert info["vendor"] == "Schneider Electric"
    assert info["product_code"] == "TM221CE16R"
    assert info["firmware"] == "V1.4.0"
    # No Product Code object (0x05) in the reply, so the product name stands in.
    assert info["model"] == "Modicon M221"
    assert info["type"] == "Field Device"

    # The request must be a well-formed FC43/MEI14 basic device-ID read to unit 1.
    assert sock.sent == bytes([0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x01,
                               0x2B, 0x0E, 0x01, 0x00])


def test_modbus_query_device_id_without_vendor_or_model_is_empty():
    sock = _StreamSock(_modbus_device_id_response([(0x06, b"dosimeter")]))

    with patch("socket.create_connection", return_value=sock):
        assert modbus.query_modbus_device_id("10.0.0.1") == {}


def test_modbus_query_device_id_rejects_short_reply():
    with patch("socket.create_connection", return_value=_StreamSock(b"\x00" * 12)):
        assert modbus.query_modbus_device_id("10.0.0.1") == {}


def test_modbus_query_device_id_rejects_non_modbus_reply():
    resp = _modbus_device_id_response([(0x00, b"Whatever")], proto=1)
    with patch("socket.create_connection", return_value=_StreamSock(resp)):
        assert modbus.query_modbus_device_id("10.0.0.1") == {}


def test_modbus_query_device_id_returns_empty_when_unreachable():
    with patch("socket.create_connection", side_effect=ConnectionRefusedError):
        assert modbus.query_modbus_device_id("10.0.0.1") == {}


def test_modbus_query_device_id_rejects_wrong_function_code():
    resp = bytearray(_modbus_device_id_response([(0x00, b"Whatever")]))
    resp[7] = 0x2A

    with patch("socket.create_connection", return_value=_StreamSock(resp)):
        assert modbus.query_modbus_device_id("10.0.0.1") == {}


def test_modbus_query_device_id_ignores_truncated_object_list():
    # Header claims one object but carries no object bytes at all.
    hdr = struct.pack(">HHHB", 1, 0, 8, 1) + bytes([0x2B, 0x0E, 0x01, 0x83, 0x00, 0x00, 1])
    with patch("socket.create_connection", return_value=_StreamSock(hdr)):
        assert modbus.query_modbus_device_id("10.0.0.1") == {}

    # Object header present, but it declares more value bytes than were sent.
    truncated = hdr + bytes([0x00, 40]) + b"short"
    with patch("socket.create_connection", return_value=_StreamSock(truncated)):
        assert modbus.query_modbus_device_id("10.0.0.1") == {}