# ot_recon/core/pcap.py
#
# Minimal capture-file reader for passive discovery.
#
# Reads what tcpdump, dumpcap or Wireshark write, using only the standard
# library: classic pcap (either byte order, microsecond or nanosecond
# timestamps) and pcapng (SHB / IDB / EPB / SPB). Link types supported are
# Ethernet, Linux cooked capture (SLL and SLL2) and raw IP. Anything else
# raises PcapError naming the link type instead of silently returning nothing -
# a passive survey that quietly reports zero assets is worse than a refusal.
#
# Each packet is yielded as a dict:
#   ts         capture timestamp (float, epoch seconds, zero if unavailable)
#   ts_ns      integer epoch nanoseconds, None if untimed or invalid
#   src/dst    IP addresses (None for non-IP frames)
#   transport  "tcp" | "udp" | None
#   sport/dport TCP/UDP ports (None for non-TCP/UDP)
#   payload    transport payload bytes (b"" when absent)
#   ethertype  Ethernet type (for PROFINET and ARP observation)
#   src_mac    source MAC when the link layer carries one
#   arp        {"ip", "mac"} for ARP frames, else None

import ipaddress
import struct
from dataclasses import asdict, dataclass
from pathlib import Path


class PcapError(ValueError):
    """Raised when a capture file cannot be decoded."""


_MAGIC_US_LE = b"\xd4\xc3\xb2\xa1"
_MAGIC_US_BE = b"\xa1\xb2\xc3\xd4"
_MAGIC_NS_LE = b"\x4d\x3c\xb2\xa1"
_MAGIC_NS_BE = b"\xa1\xb2\x3c\x4d"

_PCAPNG_SHB = 0x0A0D0D0A
_PCAPNG_IDB = 0x00000001
_PCAPNG_EPB = 0x00000006
_PCAPNG_SPB = 0x00000003
_PCAPNG_BOM_LE = b"\x4d\x3c\x2b\x1a"

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = (12, 14, 101)
LINKTYPE_SLL = 113
LINKTYPE_SLL2 = 276

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_ARP = 0x0806
ETHERTYPE_VLAN = 0x8100
ETHERTYPE_QINQ = 0x88A8
ETHERTYPE_IPV6 = 0x86DD
ETHERTYPE_PROFINET = 0x8892


# Bound single allocations and section state, independently of file size.
MAX_FRAME_BYTES = 16 * 1024 * 1024
MAX_INTERFACES = 4096
_NS = 1_000_000_000


@dataclass
class CaptureQuality:
    """One reader's file-wide counters. Packet issue categories may overlap."""

    format: str = ""
    sections: int = 0
    interfaces: int = 0
    records: int = 0
    decoded: int = 0
    short_records: int = 0
    snaplen_truncated: int = 0
    invalid_lengths: int = 0
    unknown_interface: int = 0
    undecodable: int = 0
    untimed: int = 0
    invalid_timestamps: int = 0
    out_of_order: int = 0
    skipped_blocks: int = 0
    unsupported_packets: int = 0
    first_ts_ns: int | None = None
    last_ts_ns: int | None = None

    def summary(self):
        result = asdict(self)
        result["skipped_records"] = self.records - self.decoded
        result["warnings"] = [
            f"{label}: {result[key]}" for key, label in (
                ("short_records", "Incomplete final records"),
                ("snaplen_truncated", "Frames shorter than wire length"),
                ("invalid_lengths", "Invalid packet lengths"),
                ("unknown_interface", "Unknown interface references"),
                ("undecodable", "Undecodable frames"),
                ("untimed", "Packets without timestamps"),
                ("invalid_timestamps", "Invalid timestamps"),
                ("out_of_order", "Timestamp regressions within an interface"),
                ("unsupported_packets", "Unsupported legacy packet blocks"),
            ) if result[key]
        ]
        return result


@dataclass
class _Interface:
    linktype: int
    snaplen: int
    ticks_per_second: int = 1_000_000
    offset: int = 0
    previous_ns: int | None = None

    def timestamp(self, ticks, quality):
        # Integer arithmetic avoids loss of sub-microsecond bits at Unix epochs.
        ns = self.offset * _NS + ticks * _NS // self.ticks_per_second
        if not -62135596800 * _NS <= ns < 253402300800 * _NS:
            quality.invalid_timestamps += 1
            return None
        if self.previous_ns is not None and ns < self.previous_ns:
            quality.out_of_order += 1
        self.previous_ns = ns
        if quality.first_ts_ns is None or ns < quality.first_ts_ns:
            quality.first_ts_ns = ns
        if quality.last_ts_ns is None or ns > quality.last_ts_ns:
            quality.last_ts_ns = ns
        return ns


def read_packets(path, *, quality=None, check_cancelled=None):
    """Stream local capture records. Pass a fresh CaptureQuality for diagnostics."""
    stats = quality if quality is not None else CaptureQuality()
    try:
        with Path(path).open("rb") as stream:
            magic = stream.read(4)
            if len(magic) < 4:
                raise PcapError(f"capture file is too short to be pcap or pcapng: {path}")
            if magic in (_MAGIC_US_LE, _MAGIC_US_BE, _MAGIC_NS_LE, _MAGIC_NS_BE):
                stats.format = "pcap"
                yield from _iter_pcap(stream, path, magic, stats, check_cancelled)
            elif magic == struct.pack("<I", _PCAPNG_SHB):
                stats.format = "pcapng"
                stream.seek(0)
                yield from _iter_pcapng(stream, path, stats, check_cancelled)
            else:
                raise PcapError(f"not a pcap or pcapng capture: {path}")
    except OSError as exc:
        raise PcapError(f"cannot read capture {path}: {exc}") from exc


def _read(stream, size, path):
    data = stream.read(size)
    if len(data) != size:
        raise PcapError(f"truncated capture {path} at byte {stream.tell()}")
    return data


def _decode_frame(interface, frame, original, ns, stats, index=0):
    if len(frame) < original:
        stats.snaplen_truncated += 1
    if len(frame) > original or (interface.snaplen and len(frame) > interface.snaplen):
        stats.invalid_lengths += 1
        return None
    packet = _decode_link(interface.linktype, frame)
    if packet is None:
        stats.undecodable += 1
        return None
    stats.decoded += 1
    packet["capture_interface"] = (stats.sections - 1, index)
    packet["ts_ns"] = ns
    packet["ts"] = ns / _NS if ns is not None else 0.0
    return packet


def _iter_pcap(stream, path, magic, stats, check):
    endian = ">" if magic in (_MAGIC_US_BE, _MAGIC_NS_BE) else "<"
    nano = magic in (_MAGIC_NS_LE, _MAGIC_NS_BE)
    header = _read(stream, 20, path)
    snaplen, network = struct.unpack_from(endian + "II", header, 12)
    linktype = network & 0xffff  # upper bits may encode FCS metadata
    _check_linktype(linktype, path)
    interface = _Interface(linktype, snaplen, _NS if nano else 1_000_000)
    stats.interfaces = stats.sections = 1
    while header := stream.read(16):
        if check:
            check()
        stats.records += 1
        if len(header) < 16:
            stats.short_records += 1
            break
        sec, frac, size, original = struct.unpack(endian + "IIII", header)
        if size > MAX_FRAME_BYTES:
            raise PcapError(f"frame exceeds {MAX_FRAME_BYTES} bytes in {path}")
        frame = stream.read(size)
        if len(frame) < size:
            stats.short_records += 1
            break
        if frac >= interface.ticks_per_second:
            stats.invalid_timestamps += 1
            ns = None
        else:
            ns = interface.timestamp(sec * interface.ticks_per_second + frac, stats)
        packet = _decode_frame(interface, frame, original, ns, stats)
        if packet is not None:
            yield packet


def _read_interface(stream, end, endian, path, check):
    if end - stream.tell() < 8:
        raise PcapError(f"short interface description in {path}")
    linktype, _, snaplen = struct.unpack(endian + "HHI", _read(stream, 8, path))
    _check_linktype(linktype, path)
    interface = _Interface(linktype, snaplen)
    seen = set()
    while stream.tell() < end:
        if check:
            check()
        code, size = struct.unpack(endian + "HH", _read(stream, 4, path))
        following = stream.tell() + ((size + 3) & ~3)
        if following > end or (code == 0 and size):
            raise PcapError(f"invalid interface option length in {path}")
        if code == 0:
            break
        if code in (9, 14):
            if code in seen or size != (1 if code == 9 else 8):
                raise PcapError(f"invalid interface time option {code} in {path}")
            seen.add(code)
            if code == 9:  # if_tsresol: high bit selects base 2 rather than 10
                resolution = _read(stream, 1, path)[0]
                interface.ticks_per_second = (2 if resolution & 128 else 10) ** (resolution & 127)
            else:  # if_tsoffset is signed seconds, not ticks
                interface.offset = struct.unpack(endian + "q", _read(stream, 8, path))[0]
        stream.seek(following)
    return interface


def _packet_block(stream, end, kind, interfaces, endian, path, stats):
    stats.records += 1
    simple = kind == _PCAPNG_SPB
    size = 4 if simple else 20
    if end - stream.tell() < size:
        stats.invalid_lengths += 1
        return None
    header = _read(stream, size, path)
    if simple:
        index = 0
        original, = struct.unpack(endian + "I", header)
        stats.untimed += 1
    else:
        index, high, low, captured, original = struct.unpack(endian + "IIIII", header)
    if index >= len(interfaces):
        stats.unknown_interface += 1
        return None
    interface = interfaces[index]
    if simple:
        captured = min(original, interface.snaplen or original)
    padded = (captured + 3) & ~3
    available = end - stream.tell()
    if padded > available or (simple and padded != available):
        stats.invalid_lengths += 1
        return None
    if captured > MAX_FRAME_BYTES:
        raise PcapError(f"frame exceeds {MAX_FRAME_BYTES} bytes in {path}")
    ns = None if simple else interface.timestamp((high << 32) | low, stats)
    return _decode_frame(interface, _read(stream, captured, path), original, ns, stats, index)


def _iter_pcapng(stream, path, stats, check):
    endian = "<"
    interfaces = []
    while header := stream.read(8):
        if check:
            check()
        start = stream.tell() - len(header)
        if len(header) != 8:
            raise PcapError(f"truncated pcapng block header in {path} at byte {start}")
        kind = struct.unpack_from(endian + "I", header)[0]
        if kind == _PCAPNG_SHB:
            # SHB type is endian invariant. Its length belongs to the NEW section.
            bom = _read(stream, 4, path)
            if bom not in (_PCAPNG_BOM_LE, _PCAPNG_BOM_LE[::-1]):
                raise PcapError(f"invalid pcapng byte-order magic in {path}")
            endian = "<" if bom == _PCAPNG_BOM_LE else ">"
        length = struct.unpack_from(endian + "I", header, 4)[0]
        if length % 4 or length < (28 if kind == _PCAPNG_SHB else 12):
            raise PcapError(f"invalid pcapng block length in {path} at byte {start}")
        end = start + length - 4
        packet = None
        if kind == _PCAPNG_SHB:
            stats.sections += 1
            interfaces.clear()
        elif kind == _PCAPNG_IDB:
            if len(interfaces) >= MAX_INTERFACES:
                raise PcapError(f"too many interfaces in pcapng section in {path}")
            interfaces.append(_read_interface(stream, end, endian, path, check))
            stats.interfaces += 1
        elif kind in (_PCAPNG_EPB, _PCAPNG_SPB):
            packet = _packet_block(stream, end, kind, interfaces, endian, path, stats)
        elif kind == 2:  # obsolete Packet Block
            stats.records += 1
            stats.unsupported_packets += 1
        else:
            stats.skipped_blocks += 1
        # Seek over metadata, options and packet padding without allocating them.
        stream.seek(end)
        if _read(stream, 4, path) != header[4:]:
            raise PcapError(f"mismatched pcapng block length in {path} at byte {start}")
        if packet is not None:
            yield packet


def _check_linktype(linktype, path):

    if linktype == LINKTYPE_ETHERNET or linktype in LINKTYPE_RAW:
        return
    if linktype in (LINKTYPE_SLL, LINKTYPE_SLL2):
        return

    raise PcapError(
        f"unsupported link type {linktype} in {path}: capture on an Ethernet, "
        "Linux cooked or raw-IP interface"
    )


def _decode_link(linktype, frame):

    if linktype == LINKTYPE_ETHERNET:
        return _decode_ethernet(frame)

    if linktype in LINKTYPE_RAW:
        return _decode_ip(frame)

    if linktype == LINKTYPE_SLL:
        if len(frame) < 16:
            return None
        protocol = struct.unpack_from("!H", frame, 14)[0]
        return _decode_ethertype(protocol, frame[16:], None)

    if linktype == LINKTYPE_SLL2:
        if len(frame) < 20:
            return None
        protocol = struct.unpack_from("!H", frame, 0)[0]
        return _decode_ethertype(protocol, frame[20:], None)

    return None


def _decode_ethernet(frame):

    if len(frame) < 14:
        return None

    _dst_mac, src_mac, ethertype = struct.unpack_from("!6s6sH", frame, 0)
    header_len = 14

    while ethertype in (ETHERTYPE_VLAN, ETHERTYPE_QINQ) and len(frame) >= header_len + 4:
        ethertype = struct.unpack_from("!H", frame, header_len + 2)[0]
        header_len += 4

    return _decode_ethertype(ethertype, frame[header_len:], src_mac)


def _decode_ethertype(ethertype, body, src_mac):

    empty = {
        "src": None, "dst": None, "transport": None,
        "sport": None, "dport": None, "payload": b"",
        "ethertype": ethertype, "src_mac": _mac(src_mac), "arp": None,
    }

    if ethertype == ETHERTYPE_ARP:
        empty["arp"] = _decode_arp(body)
        return empty

    if ethertype in (ETHERTYPE_IPV4, ETHERTYPE_IPV6):
        packet = _decode_ip(body)
        if packet is None:
            return None
        packet["ethertype"] = ethertype
        packet["src_mac"] = _mac(src_mac)
        return packet

    # PROFINET DCP and other bare Ethernet protocols carry no IP; the
    # ethertype is still evidence that the segment speaks the protocol.
    return empty


def _decode_ip(data):

    if not data:
        return None

    version = data[0] >> 4

    if version == 4:
        return _decode_ipv4(data)
    if version == 6:
        return _decode_ipv6(data)
    return None


def _decode_ipv4(data):

    if len(data) < 20:
        return None

    ihl = (data[0] & 0x0F) * 4
    if ihl < 20 or len(data) < ihl:
        return None

    protocol = data[9]
    src = ".".join(str(b) for b in data[12:16])
    dst = ".".join(str(b) for b in data[16:20])

    return _decode_transport(protocol, src, dst, data[ihl:])


def _decode_ipv6(data):

    if len(data) < 40:
        return None

    next_header = data[6]
    src = str(ipaddress.IPv6Address(data[8:24]))
    dst = str(ipaddress.IPv6Address(data[24:40]))

    return _decode_transport(next_header, src, dst, data[40:])


def _decode_transport(protocol, src, dst, body):

    packet = {
        "src": src, "dst": dst, "transport": None,
        "sport": None, "dport": None, "payload": b"",
        "ethertype": None, "src_mac": None, "arp": None,
    }

    if protocol == 6:  # TCP
        if len(body) < 20:
            return None
        sport, dport = struct.unpack_from("!HH", body, 0)
        data_offset = (body[12] >> 4) * 4
        packet.update({
            "transport": "tcp", "sport": sport, "dport": dport,
            "payload": body[data_offset:],
        })
        return packet

    if protocol == 17:  # UDP
        if len(body) < 8:
            return None
        sport, dport, length = struct.unpack_from("!HHH", body, 0)
        payload = body[8:length] if 8 <= length <= len(body) else body[8:]
        packet.update({
            "transport": "udp", "sport": sport, "dport": dport,
            "payload": payload,
        })
        return packet

    # ICMP and everything else: still worth knowing the host exists.
    return packet


def _decode_arp(body):

    if len(body) < 28:
        return None

    htype, ptype, hlen, plen = struct.unpack_from("!HHBB", body, 0)

    if htype != 1 or ptype != ETHERTYPE_IPV4 or hlen != 6 or plen != 4:
        return None

    sender_mac = _mac(body[8:14])
    sender_ip = ".".join(str(b) for b in body[14:18])

    return {"ip": sender_ip, "mac": sender_mac}


def _mac(raw):

    if not raw:
        return None

    return ":".join(f"{b:02x}" for b in raw)
