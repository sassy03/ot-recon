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
#   ts         capture timestamp (float, epoch seconds)
#   src/dst    IP addresses (None for non-IP frames)
#   transport  "tcp" | "udp" | None
#   sport/dport TCP/UDP ports (None for non-TCP/UDP)
#   payload    transport payload bytes (b"" when absent)
#   ethertype  Ethernet type (for PROFINET and ARP observation)
#   src_mac    source MAC when the link layer carries one
#   arp        {"ip", "mac"} for ARP frames, else None

import ipaddress
import struct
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


def read_packets(path):
    """Yield every packet in a pcap or pcapng capture."""

    try:
        raw = Path(path).read_bytes()
    except OSError as e:
        raise PcapError(f"cannot read capture {path}: {e}") from e

    if len(raw) < 4:
        raise PcapError(f"capture file is too short to be pcap or pcapng: {path}")

    magic = raw[:4]

    if magic in (_MAGIC_US_LE, _MAGIC_US_BE, _MAGIC_NS_LE, _MAGIC_NS_BE):
        return _iter_pcap(raw, path)

    if magic == b"\x0a\x0d\x0d\x0a":
        return _iter_pcapng(raw, path)

    raise PcapError(f"not a pcap or pcapng capture: {path}")


def _iter_pcap(raw, path):

    magic = raw[:4]
    endian = ">" if magic in (_MAGIC_US_BE, _MAGIC_NS_BE) else "<"
    nano = magic in (_MAGIC_NS_LE, _MAGIC_NS_BE)

    if len(raw) < 24:
        raise PcapError(f"truncated pcap header: {path}")

    linktype = struct.unpack_from(endian + "I", raw, 20)[0]
    _check_linktype(linktype, path)

    offset = 24

    while offset + 16 <= len(raw):

        ts_sec, ts_frac, incl_len, _orig_len = struct.unpack_from(
            endian + "IIII", raw, offset
        )
        offset += 16

        frame = raw[offset: offset + incl_len]
        offset += incl_len

        if len(frame) < incl_len:
            break

        packet = _decode_link(linktype, frame)
        if packet is None:
            continue

        packet["ts"] = ts_sec + ts_frac / (1e9 if nano else 1e6)
        yield packet


def _iter_pcapng(raw, path):

    offset = 0
    endian = "<"
    linktypes = []

    while offset + 12 <= len(raw):

        block_type = struct.unpack_from(endian + "I", raw, offset)[0]

        if block_type == _PCAPNG_SHB:
            byte_order_magic = raw[offset + 8: offset + 12]
            if byte_order_magic == _PCAPNG_BOM_LE:
                endian = "<"
            else:
                endian = ">"
            linktypes = []

        block_len = struct.unpack_from(endian + "I", raw, offset + 4)[0]

        if block_len < 12 or offset + block_len > len(raw):
            raise PcapError(f"truncated or corrupt pcapng block in {path}")

        body = raw[offset + 8: offset + block_len - 4]

        if block_type == _PCAPNG_IDB and len(body) >= 8:
            linktype = struct.unpack_from(endian + "H", body, 0)[0]
            _check_linktype(linktype, path)
            linktypes.append(linktype)

        elif block_type == _PCAPNG_EPB and len(body) >= 20:
            interface_id, ts_high, ts_low, caplen, _orig = struct.unpack_from(
                endian + "IIIII", body, 0
            )
            frame = body[20: 20 + caplen]
            if linktypes and interface_id < len(linktypes):
                packet = _decode_link(linktypes[interface_id], frame)
                if packet is not None:
                    packet["ts"] = ((ts_high << 32) | ts_low) / 1e6
                    yield packet

        elif block_type == _PCAPNG_SPB and len(body) >= 4 and linktypes:
            orig_len = struct.unpack_from(endian + "I", body, 0)[0]
            frame = body[4: 4 + orig_len]
            packet = _decode_link(linktypes[0], frame)
            if packet is not None:
                packet["ts"] = 0.0
                yield packet

        offset += block_len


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
