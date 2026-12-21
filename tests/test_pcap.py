"""Small synthetic capture files. No adapter, clock or real traffic required."""

import io
import struct
from pathlib import Path

import pytest

from ot_recon.core import passive, pcap
from tests.test_passive import _enip_list_identity, _udp_frame, _write_pcap


FRAME = _udp_frame("10.0.0.1", "10.0.0.2", 1000, 1001, b"x")


def block(kind, data, order="<"):
    data += bytes(-len(data) % 4)
    length = len(data) + 12
    return struct.pack(order + "II", kind, length) + data + struct.pack(order + "I", length)


def section(order="<"):
    return block(0x0a0d0d0a, struct.pack(order + "IHHq", 0x1a2b3c4d, 1, 0, -1), order)


def interface(order="<", resolution=None, offset=0, snaplen=65535):
    data = struct.pack(order + "HHI", 1, 0, snaplen)
    if resolution is not None:
        data += struct.pack(order + "HH3sx", 2, 3, b"abc")
        data += struct.pack(order + "HHB3x", 9, 1, resolution)
    if offset:
        data += struct.pack(order + "HHq", 14, 8, offset)
    return block(1, data + bytes(4), order)


def enhanced(ticks, index=0, order="<", frame=FRAME, size=None):
    header = struct.pack(order + "IIIII", index, ticks >> 32, ticks & 0xffffffff,
                         len(frame) if size is None else size, len(frame))
    return block(6, header + frame, order)


def read(tmp_path, data):
    path = tmp_path / "input"
    path.write_bytes(data)
    stats = pcap.CaptureQuality()
    return list(pcap.read_packets(path, quality=stats)), stats.summary()


def test_clocks_are_per_interface_and_per_section(tmp_path):
    ticks = 1_700_000_000_123_456_789
    packets, stats = read(tmp_path, section() + interface(resolution=9, offset=-3)
                          + interface(resolution=0x8a, offset=2)
                          + enhanced(ticks) + enhanced(1536, 1) + enhanced(ticks - 1)
                          + section(">") + interface(">", offset=-1)
                          + enhanced(1_500_000, order=">") + enhanced(10, 1, ">"))
    assert [p["ts_ns"] for p in packets] == [
        ticks - 3_000_000_000, 3_500_000_000, ticks - 3_000_000_001, 500_000_000]
    assert packets[1]["ts"] == 3.5
    assert stats["sections"] == 2 and stats["interfaces"] == 3
    assert stats["out_of_order"] == stats["unknown_interface"] == 1
    assert stats["first_ts_ns"] == 500_000_000
    assert stats["last_ts_ns"] == ticks - 3_000_000_000


@pytest.mark.parametrize("order", ["<", ">"])
@pytest.mark.parametrize("nano", [True, False])
def test_classic_fraction_and_short_tail(tmp_path, order, nano):
    data = _write_pcap(tmp_path / "c", [FRAME], big_endian=order == ">", nano=nano).read_bytes()
    data = data[:28] + struct.pack(order + "I", 123456) + data[32:]
    packets, stats = read(tmp_path, data + b"tail")
    assert packets[0]["ts_ns"] == 1700000000 * 10**9 + 123456 * (1 if nano else 1000)
    assert stats["short_records"] == stats["skipped_records"] == 1
    assert stats["decoded"] == 1


def test_simple_block_snaplen_and_padding(tmp_path):
    data = section() + interface(snaplen=len(FRAME)) + block(3, struct.pack("<I", 100) + FRAME)
    packets, stats = read(tmp_path, data)
    assert packets[0]["ts"] == 0.0 and packets[0]["ts_ns"] is None
    assert packets[0]["payload"] == b"x"
    assert stats["untimed"] == stats["snaplen_truncated"] == 1
    assert stats["first_ts_ns"] is None


def test_skips_bad_records_only_at_valid_boundaries(tmp_path):
    data = section() + interface() + enhanced(1, size=1000) + enhanced(2, frame=b"x")
    packets, stats = read(tmp_path, data + block(2, b"") + enhanced(3))
    assert stats["invalid_lengths"] == stats["undecodable"] == stats["unsupported_packets"] == 1
    assert stats["records"] == 4 and stats["skipped_records"] == 3
    assert [p["ts_ns"] for p in packets] == [3000]


@pytest.mark.parametrize("bad", [
    section()[:8] + bytes(20),
    section() + b"x",
    section() + interface() + enhanced(1)[:-1],
    section() + interface() + enhanced(1)[:-4] + bytes(4),
    section() + struct.pack("<II", 99, 13) + bytes(5),
    section() + block(1, struct.pack("<HHIHH", 1, 0, 100, 9, 5)),
    section() + block(1, struct.pack("<HHIHHI", 1, 0, 100, 14, 4, 0)),
])
def test_structural_corruption_stops_read(tmp_path, bad):
    with pytest.raises(pcap.PcapError):
        read(tmp_path, bad)


def test_bounded_reads_lazy_iteration_and_close(monkeypatch):
    first = section() + interface() + block(99, bytes(200000)) + enhanced(1)

    class Guarded(io.BytesIO):
        def read(self, n=-1):
            assert 0 <= n <= len(FRAME)
            return super().read(n)

    stream = Guarded(first + enhanced(2) * 1000)
    monkeypatch.setattr(Path, "open", lambda *args: stream)
    packets = pcap.read_packets("fixture")
    assert next(packets)["ts_ns"] == 1000
    assert stream.tell() == len(first)
    packets.close()
    assert stream.closed


def test_classic_does_not_allocate_declared_giant_frame(tmp_path):
    data = _write_pcap(tmp_path / "c", []).read_bytes()
    with pytest.raises(pcap.PcapError, match="frame exceeds"):
        read(tmp_path, data + struct.pack("<IIII", 0, 0, 0xffffffff, 0xffffffff))


def test_interface_limit_resets_at_section_boundary(tmp_path, monkeypatch):
    monkeypatch.setattr(pcap, "MAX_INTERFACES", 1)
    read(tmp_path, (section() + interface()) * 2)
    with pytest.raises(pcap.PcapError, match="too many interfaces"):
        read(tmp_path, section() + interface() * 2)


def test_cancellation_closes_stream_even_without_decoded_packets(monkeypatch):
    stream = io.BytesIO(section() + block(99, b"") * 10)
    monkeypatch.setattr(Path, "open", lambda *args: stream)

    def cancel():
        raise RuntimeError("cancelled")

    with pytest.raises(RuntimeError, match="cancelled"):
        list(pcap.read_packets("fixture", check_cancelled=cancel))
    assert stream.closed

def test_host_and_identity_windows_keep_nanoseconds_and_ignore_untimed(tmp_path):
    frame = _udp_frame("10.0.0.1", "10.0.0.2", 44818, 1111, _enip_list_identity())
    first = 1_700_000_000_000_000_001
    data = section() + interface(resolution=9)
    data += block(3, struct.pack("<I", len(frame)) + frame)
    data += enhanced(first + 1, frame=frame) + enhanced(first, frame=frame)
    path = tmp_path / "precise.pcapng"
    path.write_bytes(data)
    result = passive.read_capture(path)
    host = result["hosts"][0]
    row = host["identity_evidence"]["model"][0]
    assert row["count"] == 3
    for item in (host, row, result["quality"]):
        assert item["first_seen"] == "2023-11-14T22:13:20.000000001+00:00"
        assert item["last_seen"] == "2023-11-14T22:13:20.000000002+00:00"


def test_epoch_zero_is_timed_and_invalid_offset_does_not_crash(tmp_path):
    data = section() + interface() + enhanced(0)
    data += interface(offset=2**63 - 1) + enhanced(1, 1)
    packets, quality = read(tmp_path, data)
    assert quality["invalid_timestamps"] == 1
    assert packets[1]["ts_ns"] is None
    host = passive.analyse(packets)[0]
    assert host["first_seen"] == host["last_seen"] == "1970-01-01T00:00:00.000000+00:00"


def test_classic_short_frame_preserves_previous_record(tmp_path):
    data = _write_pcap(tmp_path / "c", [FRAME, FRAME]).read_bytes()
    packets, quality = read(tmp_path, data[:-1])
    assert len(packets) == 1
    assert quality["short_records"] == 1
    assert quality["skipped_records"] == 1


def test_classic_stream_stops_at_requested_record(tmp_path, monkeypatch):
    first = _write_pcap(tmp_path / "c", [FRAME]).read_bytes()
    stream = io.BytesIO(first + first[24:] * 1000)
    monkeypatch.setattr(Path, "open", lambda *args: stream)
    packets = pcap.read_packets("fixture")
    assert next(packets)["payload"] == b"x"
    assert stream.tell() == len(first)
    packets.close()
    assert stream.closed


def test_identity_rows_are_scoped_to_interface_and_section(tmp_path):
    frame = _udp_frame("10.0.0.1", "10.0.0.2", 44818, 1111, _enip_list_identity())
    path = tmp_path / "multi.pcapng"
    path.write_bytes(section() + interface() + interface() + enhanced(1, frame=frame)
                     + enhanced(2, 1, frame=frame) + section() + interface() + enhanced(3, frame=frame))
    rows = passive.read_capture(path)["hosts"][0]["identity_evidence"]["model"]
    assert [(r["section"], r["interface"], r["count"]) for r in rows] == [
        (0, 0, 1), (0, 1, 1), (1, 0, 1)]
