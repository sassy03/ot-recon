import struct
import sys

import pytest

from ot_recon import main as main_module
from ot_recon.core import engine as engine_module
from ot_recon.core import enricher, pcap, passive


# --- frame builders -------------------------------------------------------

def _ethernet(src_mac, ethertype, body):
    return src_mac + b"\x00\x11\x22\x33\x44\x55" + struct.pack("!H", ethertype) + body


def _ipv4(src, dst, protocol, body):
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 20 + len(body), 0, 0, 64, protocol, 0,
        bytes(int(o) for o in src.split(".")),
        bytes(int(o) for o in dst.split(".")),
    )
    return header + body


def _udp_frame(src, dst, sport, dport, payload, src_mac=b"\xaa\xbb\xcc\xdd\xee\xff"):
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    return _ethernet(src_mac, 0x0800, _ipv4(src, dst, 17, udp))


def _tcp_frame(src, dst, sport, dport, payload, src_mac=b"\xaa\xbb\xcc\xdd\xee\xff"):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 5 << 4, 0x18, 8192, 0, 0) + payload
    return _ethernet(src_mac, 0x0800, _ipv4(src, dst, 6, tcp))


def _enip_list_identity(name=b"1756-L61"):
    identity = struct.pack("<HHHBBHI", 1, 14, 0x0030, 3, 7, 0, 0x1234ABCD)
    identity += bytes([len(name)]) + name + b"\x03"
    value = struct.pack("<H", 1) + b"\x00" * 16 + identity
    item = struct.pack("<HH", 0x000C, len(value)) + value
    return (
        struct.pack("<HHII", 0x0063, len(item) + 2, 0, 0)
        + b"\x00" * 8
        + struct.pack("<I", 0)
        + struct.pack("<H", 1)
        + item
    )


def _modbus_device_id():
    objects = b""
    for object_id, value in ((0x00, b"Rockwell Automation"), (0x01, b"1756-EN2T"), (0x02, b"V6.1")):
        objects += bytes([object_id, len(value)]) + value

    pdu = bytes([0x2B, 0x0E, 0x01, 0x83, 0x00, 0x00, 0x03]) + objects

    return struct.pack("!HHHB", 1, 0, 1 + len(pdu), 1) + pdu


def _write_pcap(path, frames, linktype=1, big_endian=False, nano=False):
    endian = ">" if big_endian else "<"
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    data = bytearray(struct.pack(endian + "IHHiIII", magic, 2, 4, 0, 0, 65535, linktype))

    for index, frame in enumerate(frames):
        data += struct.pack(endian + "IIII", 1700000000 + index, 0, len(frame), len(frame))
        data += frame

    path.write_bytes(bytes(data))

    return path


def _pcapng_block(block_type, body):
    padding = (-len(body)) % 4
    total = 12 + len(body) + padding

    return (
        struct.pack("<II", block_type, total)
        + body
        + b"\x00" * padding
        + struct.pack("<I", total)
    )


def _write_pcapng(path, frames, linktype=1):
    data = bytearray()
    data += _pcapng_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    data += _pcapng_block(0x00000001, struct.pack("<HHI", linktype, 0, 65535))

    for index, frame in enumerate(frames):
        stamp = 1700000000 * 1_000_000 + index
        body = struct.pack("<IIIII", 0, stamp >> 32, stamp & 0xFFFFFFFF, len(frame), len(frame))
        data += _pcapng_block(0x00000006, body + frame)

    path.write_bytes(bytes(data))

    return path


# --- capture reader -------------------------------------------------------

def test_reads_classic_pcap(tmp_path):
    path = _write_pcap(tmp_path / "c.pcap", [_udp_frame("10.0.0.5", "10.0.0.9", 44818, 5555, _enip_list_identity())])

    packets = list(pcap.read_packets(path))

    assert len(packets) == 1
    assert packets[0]["src"] == "10.0.0.5"
    assert packets[0]["sport"] == 44818
    assert packets[0]["transport"] == "udp"
    assert packets[0]["ts"] > 0


def test_reads_big_endian_pcap(tmp_path):
    path = _write_pcap(
        tmp_path / "be.pcap",
        [_tcp_frame("10.0.0.6", "10.0.0.9", 502, 6000, b"\x00\x00")],
        big_endian=True,
    )

    packets = list(pcap.read_packets(path))

    assert packets[0]["sport"] == 502
    assert packets[0]["transport"] == "tcp"


def test_reads_pcapng(tmp_path):
    path = _write_pcapng(tmp_path / "c.pcapng", [_udp_frame("10.0.0.7", "10.0.0.9", 502, 5555, _modbus_device_id())])

    packets = list(pcap.read_packets(path))

    assert len(packets) == 1
    assert packets[0]["src"] == "10.0.0.7"
    assert packets[0]["dport"] == 5555


def test_rejects_a_file_that_is_not_a_capture(tmp_path):
    path = tmp_path / "notes.bin"
    path.write_bytes(b"definitely not a capture")

    with pytest.raises(pcap.PcapError, match="not a pcap or pcapng"):
        list(pcap.read_packets(path))


def test_rejects_an_unsupported_link_type(tmp_path):
    path = _write_pcap(tmp_path / "wifi.pcap", [b"\x00" * 40], linktype=127)

    with pytest.raises(pcap.PcapError, match="unsupported link type 127"):
        list(pcap.read_packets(path))


# --- passive analysis -----------------------------------------------------

def test_identity_from_enip_list_identity_reply(tmp_path):
    path = _write_pcap(tmp_path / "c.pcap", [_udp_frame("192.168.10.5", "192.168.10.1", 44818, 52000, _enip_list_identity())])

    data = passive.analyse(pcap.read_packets(path))

    assert len(data) == 1
    host = data[0]
    assert host["ip"] == "192.168.10.5"
    assert host["vendor"] == "Rockwell Automation/Allen-Bradley"
    assert host["model"] == "1756-L61"
    assert host["firmware"] == "3.07"
    assert host["fingerprint_method"] == "passive capture"
    assert [p["port"] for p in host["ports"]] == [44818]
    assert [p["service"] for p in host["ports"]] == ["enip"]
    assert any("ListIdentity" in e for e in host["evidence"])


def test_identity_from_modbus_device_identification(tmp_path):
    path = _write_pcap(tmp_path / "c.pcap", [_udp_frame("192.168.10.6", "192.168.10.1", 502, 52001, _modbus_device_id())])

    host = passive.analyse(pcap.read_packets(path))[0]

    assert host["vendor"] == "Rockwell Automation"
    assert host["model"] == "1756-EN2T"
    assert host["firmware"] == "V6.1"
    assert host["passive_protocols"] == ["Modbus"]


def test_client_ephemeral_ports_are_not_reported_as_services(tmp_path):
    """A HMI polling a PLC from port 52000 is not offering port 52000."""

    frames = [
        _tcp_frame("10.0.0.9", "10.0.0.5", 52000, 44818, b"\x00" * 8),
        _tcp_frame("10.0.0.5", "10.0.0.9", 44818, 52000, b"\x00" * 8),
    ]
    path = _write_pcap(tmp_path / "c.pcap", frames)

    data = {host["ip"]: host for host in passive.analyse(pcap.read_packets(path))}

    assert [p["port"] for p in data["10.0.0.9"]["ports"]] == []
    assert [p["port"] for p in data["10.0.0.5"]["ports"]] == [44818]


def test_scope_filter_keeps_only_matching_hosts(tmp_path):
    frames = [
        _tcp_frame("10.0.0.5", "10.0.0.9", 102, 52000, b"\x03\x00\x00\x16"),
        _tcp_frame("172.16.4.5", "172.16.4.9", 102, 52000, b"\x03\x00\x00\x16"),
    ]
    path = _write_pcap(tmp_path / "c.pcap", frames)

    data = passive.analyse(pcap.read_packets(path), scope=["10.0.0.0/24"])

    assert [host["ip"] for host in data] == ["10.0.0.5"]


def test_passive_hosts_enrich_into_ot_ports(tmp_path):
    path = _write_pcap(tmp_path / "c.pcap", [_udp_frame("192.168.10.5", "192.168.10.1", 44818, 52000, _enip_list_identity())])

    data = enricher.enrich(passive.analyse(pcap.read_packets(path)))

    assert data[0]["ot_ports"]
    assert data[0]["ot_ports"][0]["protocol"] == "EtherNet/IP"


def test_capture_summary_counts_protocols(tmp_path):
    frames = [
        _udp_frame("192.168.10.5", "192.168.10.1", 44818, 52000, _enip_list_identity()),
        _udp_frame("192.168.10.6", "192.168.10.1", 502, 52001, _modbus_device_id()),
    ]
    path = _write_pcap(tmp_path / "c.pcap", frames)

    data = passive.analyse(pcap.read_packets(path))
    summary = passive.capture_summary(2, data)

    assert summary["packets_analysed"] == 2
    assert summary["hosts_seen"] == 2
    assert summary["protocols"] == {"EtherNet/IP": 1, "Modbus": 1}


# --- CLI ------------------------------------------------------------------

def test_passive_command_exports_without_touching_the_network(tmp_path, monkeypatch, capsys):
    capture = _write_pcap(tmp_path / "c.pcap", [_udp_frame("192.168.10.5", "192.168.10.1", 44818, 52000, _enip_list_identity())])

    monkeypatch.setattr(engine_module, "OUTPUT_DIR", tmp_path / "output")
    monkeypatch.setattr(sys, "argv", [
        "ot-recon", "passive", "--pcap", str(capture),
        "--format", "json", "--no-history",
    ])

    main_module.main()

    written = list((tmp_path / "output").glob("report_*.json"))
    assert len(written) == 1
    assert "192.168.10.5" in written[0].read_text()


def test_passive_command_explains_an_empty_capture(tmp_path, monkeypatch, capsys):
    capture = _write_pcap(tmp_path / "c.pcap", [])

    monkeypatch.setattr(sys, "argv", ["ot-recon", "passive", "--pcap", str(capture), "--no-history"])

    with pytest.raises(SystemExit) as excinfo:
        main_module.main()

    assert excinfo.value.code == 1
    assert "no hosts found" in capsys.readouterr().out


def test_passive_command_reports_a_missing_capture(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["ot-recon", "passive", "--pcap", str(tmp_path / "absent.pcap")])

    with pytest.raises(SystemExit) as excinfo:
        main_module.main()

    assert excinfo.value.code == 2
    assert "Capture file not found" in capsys.readouterr().out


def test_passive_modbus_identity_uses_latin_1_like_active_scan(tmp_path):
    objects = b""
    for object_id, value in ((0x00, b"B\xfchr"), (0x01, b"X20"), (0x02, b"1.0")):
        objects += bytes([object_id, len(value)]) + value
    pdu = bytes([0x2B, 0x0E, 0x01, 0x83, 0x00, 0x00, 0x03]) + objects
    payload = struct.pack("!HHHB", 1, 0, 1 + len(pdu), 1) + pdu
    path = _write_pcap(tmp_path / "c.pcap", [_udp_frame("192.168.10.6", "192.168.10.1", 502, 52001, payload)])

    host = passive.analyse(pcap.read_packets(path))[0]

    assert host["vendor"] == "B\xfchr"


def test_passive_command_passes_cve_flags_to_risk(tmp_path, monkeypatch):
    capture = _write_pcap(
        tmp_path / "c.pcap",
        [_udp_frame("192.168.10.5", "192.168.10.1", 44818, 52000, _enip_list_identity())],
    )
    monkeypatch.setattr(engine_module, "OUTPUT_DIR", tmp_path / "output")
    captured = {}

    def fake_risk(data, cve_config=None, verbose=False):
        captured["cve_config"] = cve_config
        return data

    monkeypatch.setattr(engine_module, "assess_risk", fake_risk)
    monkeypatch.setattr(sys, "argv", [
        "ot-recon", "passive", "--pcap", str(capture),
        "--no-history", "--cve-live", "--cve-timeout", "7",
    ])

    main_module.main()

    assert captured["cve_config"]["live_lookup"] is True
    assert captured["cve_config"]["request_timeout"] == 7


def test_repeated_and_conflicting_identity_packets():
    def packet(name, ts):
        return {"src": "10.0.0.1", "sport": 44818, "transport": "udp",
                "payload": _enip_list_identity(name), "ts": ts}

    host = passive.analyse([packet(b"Adapter", 20), packet(b"Other", 15),
                            packet(b"Adapter", 10), packet(b"Adapter", 0)])[0]
    assert host["model"] == "Adapter"
    assert host["identity_conflicts"]["model"] == ["Adapter", "Other"]
    row = host["identity_evidence"]["model"][0]
    assert row == {"source": "passive:EtherNet/IP:44818/udp", "value": "Adapter",
                   "kind": "observed", "count": 3, "first_seen": "1970-01-01T00:00:10.000000+00:00",
                   "last_seen": "1970-01-01T00:00:20.000000+00:00"}


def test_arp_conflict_preserves_first_mac():
    def arp(mac):
        return {"arp": {"ip": "10.0.0.1", "mac": mac}}

    host = passive.analyse([arp("AA:BB"), arp("aa:bb"), arp("cc:dd")])[0]
    assert host["mac"] == "AA:BB"
    assert host["identity_conflicts"] == {"mac": ["AA:BB", "cc:dd"]}
    assert host["identity_evidence"]["mac"][0]["first_seen"] is None


@pytest.mark.parametrize("make,parse", [
    (_enip_list_identity, passive._enip_identity),
    (_modbus_device_id, passive._modbus_device_id),
])
def test_incomplete_identity_never_contributes_fields(make, parse):
    payload = make()
    assert parse(payload)["vendor"]
    for end in range(len(payload)):
        assert not parse(payload[:end]), end


def test_modbus_cannot_borrow_from_following_message():
    first = bytearray(_modbus_device_id())
    first[4:6] = (len(first) - 7).to_bytes(2, "big")
    assert not passive._modbus_device_id(first[:-1] + _modbus_device_id())
    assert passive._modbus_device_id(_modbus_device_id() * 2)["firmware"] == "V6.1"


def test_modbus_duplicate_object_is_ambiguous():
    data = bytearray(_modbus_device_id())
    data[16 + data[15]] = data[14]
    assert not passive._modbus_device_id(data)


def test_enip_invalid_length_status_and_ambiguous_items():
    for index in (2, 8, 24, 28, 62):
        data = bytearray(_enip_list_identity())
        data[index] += 1
        assert not passive._enip_identity(data)
        packet = {"src": "10.0.0.1", "sport": 44818, "transport": "udp", "payload": bytes(data)}
        host, = passive.analyse([packet])
        assert not host["identity_evidence"] and not host["serial_number"]


def test_profinet_ethertype_does_not_assert_dcp():
    mac = "00:11:22:33:44:55"
    host, = passive.analyse([{"arp": {"ip": "10.0.0.1", "mac": mac}},
                              {"ethertype": pcap.ETHERTYPE_PROFINET, "src_mac": mac}])
    assert "PROFINET" in host["passive_protocols"]
    assert "DCP" not in " ".join(host["evidence"])
