# ot_recon/core/protocols/cip.py
#
# Native, read-only EtherNet/IP (CIP) client.
#
#   ListIdentity (0x0063)   one request; identifies the device.
#   Backplane walk          RegisterSession, then for each slot an
#                           Unconnected_Send (0x52) to the Connection Manager
#                           (class 0x06, instance 1) carrying Get_Attributes_All
#                           for the Identity object (class 0x01, instance 1),
#                           routed through port 1 (backplane) to that slot.
#                           Only run for Rockwell PLCs / communication adapters
#                           (see should_walk_backplane).
#
# No writes, no connected (Class 3) messaging, no other CIP services.

import socket
import struct
import time

from ot_recon.core.protocol_evidence import Rejected

# Encapsulation commands
CMD_LIST_IDENTITY = 0x0063
CMD_REGISTER_SESSION = 0x0065
CMD_UNREGISTER_SESSION = 0x0066
CMD_SEND_RR_DATA = 0x006F

# Common Packet Format item types
ITEM_NULL_ADDRESS = 0x0000
ITEM_IDENTITY = 0x000C
ITEM_UNCONNECTED_DATA = 0x00B2

# CIP services
SVC_GET_ATTRIBUTES_ALL = 0x01
SVC_UNCONNECTED_SEND = 0x52
REPLY_BIT = 0x80

BACKPLANE_PORT = 1
ROCKWELL_VENDOR_ID = 1
DEFAULT_MAX_SLOTS = 17            # 1756-A17 chassis: slots 0..16

# Unconnected_Send timing: tick = 2^7 ms = 128 ms, 14 ticks ~= 1.8 s
PRIORITY_TIME_TICK = 0x07
TIMEOUT_TICKS = 0x0E

SENDER_CONTEXT = b"OT-RECON"

# NOTE: only vendor 1 is relied on by the tool (CVE rules, backplane walk).
# Verify the other IDs against the ODVA vendor list before depending on them.
CIP_VENDORS = {
    1: "Rockwell Automation/Allen-Bradley",
    40: "Phoenix Contact",
    50: "WAGO",
    243: "Beckhoff Automation",
    282: "Schneider Electric",
    517: "Endress+Hauser",
    808: "OMRON",
    1070: "HMS Networks (Anybus)",
}

# CIP Identity Object device state values (CIP Vol 1, chapter 5).
CIP_DEVICE_STATES = {
    0: "Nonexistent", 1: "Device Self Testing", 2: "Standby", 3: "Operational",
    4: "Major Recoverable Fault", 5: "Major Unrecoverable Fault",
    255: "Default for Get_Attributes_All",
}

# Rockwell controller keyswitch in the Identity status word (KB 28917).
# The two bytes are the low byte and high byte of the status word.
ROCKWELL_KEYSWITCH = {
    0x60: {0x10: "RUN", 0x11: "RUN", 0x30: "REMOTE RUN", 0x31: "REMOTE RUN"},
    0x70: {0x20: "PROG", 0x21: "PROG", 0x30: "REMOTE PROG", 0x31: "REMOTE PROG"},
}

CIP_DEVICE_TYPES = {
    0x00: "Generic Device",
    0x02: "AC Drive",
    0x07: "General Purpose Discrete I/O",
    0x0C: "Communications Adapter",
    0x0E: "Programmable Logic Controller",
    0x10: "Position Controller",
    0x15: "Human-Machine Interface",
    0x2B: "Generic Device (Keyable)",
    0x2C: "Managed Ethernet Switch",
}

# Device types that sit in / front a chassis worth walking.
BACKPLANE_DEVICE_TYPES = frozenset({0x0C, 0x0E})


# --------------------------------------------------------------------------
# Identity object parsing
# --------------------------------------------------------------------------

def parse_identity_item(data: bytes, has_encap_header: bool = False) -> dict:
    """Parse Identity object attributes.

    has_encap_header=True for a ListIdentity item, which starts with the
    encapsulation protocol version (2) and a sockaddr (16). A
    Get_Attributes_All reply starts directly with the vendor ID - and vendor
    ID 1 (Rockwell) encodes as b"\\x01\\x00", exactly like encap version 1,
    so this must never be guessed from the bytes."""

    offset = 18 if has_encap_header else 0
    if len(data) < offset + 15:
        return Rejected("incomplete")

    vendor_id, device_type_id, product_code, rev_maj, rev_min, status, serial = struct.unpack_from(
        "<HHHBBHI", data, offset
    )
    offset += 14

    name_len = data[offset]
    offset += 1
    if len(data) < offset + name_len:
        return Rejected("incomplete")
    product_name = data[offset: offset + name_len].decode("utf-8", errors="replace").strip()
    offset += name_len

    state = data[offset] if len(data) > offset else None

    keyswitch = None
    if vendor_id == ROCKWELL_VENDOR_ID:
        keyswitch = ROCKWELL_KEYSWITCH.get(status & 0xFF, {}).get((status >> 8) & 0xFF)

    return {
        "vendor_id": vendor_id,
        "vendor": CIP_VENDORS.get(vendor_id, f"Vendor {vendor_id}"),
        "device_type_id": device_type_id,
        "device_type": CIP_DEVICE_TYPES.get(device_type_id, f"Type {device_type_id}"),
        "product_code": product_code,
        "firmware": f"{rev_maj}.{rev_min:02d}",
        "revision": {"major": rev_maj, "minor": rev_min},
        "status": status,
        "status_hex": f"0x{status:04X}",
        "keyswitch": keyswitch,
        "serial_number": f"{serial:08X}",
        "product_name": product_name,
        "model": product_name,
        "state": state,
        "device_state": CIP_DEVICE_STATES.get(state) if state is not None else None,
    }


def should_walk_backplane(identity: dict) -> bool:
    """Only Rockwell PLCs and communication adapters get a backplane walk.
    Falls back to the text fields when numeric IDs are absent (e.g. data
    that came from the enip-info NSE script)."""

    if not identity:
        return False

    vendor_id = identity.get("vendor_id")
    if vendor_id is not None:
        rockwell = vendor_id == ROCKWELL_VENDOR_ID
    else:
        vendor = str(identity.get("vendor") or "").lower()
        rockwell = "rockwell" in vendor or "allen-bradley" in vendor

    type_id = identity.get("device_type_id")
    if type_id is not None:
        chassis_type = type_id in BACKPLANE_DEVICE_TYPES
    else:
        dtype = str(identity.get("device_type") or "")
        chassis_type = "Programmable Logic Controller" in dtype or "Communications Adapter" in dtype

    return rockwell and chassis_type


# --------------------------------------------------------------------------
# Encapsulation / CPF helpers
# --------------------------------------------------------------------------

def _encap(command: int, data: bytes = b"", session: int = 0) -> bytes:
    return struct.pack("<HHII8sI", command, len(data), session, 0, SENDER_CONTEXT, 0) + data


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def _recv_encap(sock: socket.socket) -> bytes:
    """Read one complete encapsulation message (24-byte header + data)."""
    hdr = _recv_exact(sock, 24)
    if len(hdr) < 24:
        return b""
    length = struct.unpack_from("<H", hdr, 2)[0]
    body = _recv_exact(sock, length)
    if len(body) < length:
        return b""
    return hdr + body


def _encap_header(resp: bytes):
    """(command, length, session, status) or None."""
    if len(resp) < 24:
        return None
    return struct.unpack_from("<HHII", resp, 0)


def _cpf_unconnected(cip_request: bytes) -> bytes:
    """SendRRData body: interface handle, timeout, 2 items (null address +
    unconnected data)."""
    return (
        struct.pack("<IHH", 0, 10, 2)
        + struct.pack("<HH", ITEM_NULL_ADDRESS, 0)
        + struct.pack("<HH", ITEM_UNCONNECTED_DATA, len(cip_request))
        + cip_request
    )


def _cpf_unconnected_payload(resp: bytes):
    """Return the CIP reply inside a SendRRData response, or None."""
    h = _encap_header(resp)
    if h is None or h[0] != CMD_SEND_RR_DATA or h[3] != 0 or len(resp) < 32:
        return None

    count = struct.unpack_from("<H", resp, 30)[0]
    offset = 32
    for _ in range(count):
        if len(resp) < offset + 4:
            return None
        item_type, item_len = struct.unpack_from("<HH", resp, offset)
        offset += 4
        if item_type == ITEM_UNCONNECTED_DATA:
            return resp[offset: offset + item_len]
        offset += item_len
    return None


def _build_unconnected_send_identity(slot: int, port: int = BACKPLANE_PORT) -> bytes:
    """Unconnected_Send to the Connection Manager, embedding
    Get_Attributes_All(Identity class 1, instance 1), routed to port/slot."""

    embedded = bytes([
        SVC_GET_ATTRIBUTES_ALL, 0x02,     # service, path size (words)
        0x20, 0x01,                       # class 0x01 (Identity)
        0x24, 0x01,                       # instance 1
    ])
    route = bytes([port & 0x0F, slot & 0xFF])  # port segment, 1-byte link address

    request = bytes([
        SVC_UNCONNECTED_SEND, 0x02,       # service, path size (words)
        0x20, 0x06,                       # class 0x06 (Connection Manager)
        0x24, 0x01,                       # instance 1
        PRIORITY_TIME_TICK, TIMEOUT_TICKS,
    ])
    request += struct.pack("<H", len(embedded)) + embedded
    if len(embedded) % 2:
        request += b"\x00"                # pad to word boundary
    request += bytes([len(route) // 2, 0x00]) + route
    return request


def _parse_identity_reply(cip_reply):
    """Get_Attributes_All reply (as returned through Unconnected_Send) ->
    identity dict, or {} for a routing/service error."""
    if not cip_reply or len(cip_reply) < 4:
        return {}, None
    service, _, general_status, add_words = cip_reply[0], cip_reply[1], cip_reply[2], cip_reply[3]
    if service != (SVC_GET_ATTRIBUTES_ALL | REPLY_BIT) or general_status != 0:
        return {}, general_status
    parsed = parse_identity_item(cip_reply[4 + 2 * add_words:], has_encap_header=False)
    return parsed, 0 if parsed else None


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------

def query_cip_identity(ip: str, port: int = 44818, timeout: float = 3.0) -> dict:
    """Send one ListIdentity (0x0063) over TCP 44818. Returns the identity
    dict (plus "requests" / "duration_s"), or {} if nothing usable came back."""

    started = time.monotonic()

    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(_encap(CMD_LIST_IDENTITY))
            resp = _recv_encap(s)
    except OSError:
        return {}

    h = _encap_header(resp)
    if not resp:
        return {}
    if h is None or len(resp) < 26:
        return Rejected("incomplete")
    if h[0] != CMD_LIST_IDENTITY or h[3] != 0:
        return Rejected("unsupported")

    item_count = struct.unpack_from("<H", resp, 24)[0]
    offset = 26
    for _ in range(item_count):
        if len(resp) < offset + 4:
            return Rejected("incomplete")
        item_type, item_len = struct.unpack_from("<HH", resp, offset)
        offset += 4
        if offset + item_len > len(resp):
            return Rejected("incomplete")
        if item_type == ITEM_IDENTITY:
            parsed = parse_identity_item(resp[offset: offset + item_len], has_encap_header=True)
            if parsed:
                parsed["requests"] = 1
                parsed["duration_s"] = round(time.monotonic() - started, 3)
            return parsed
        offset += item_len

    return Rejected("unsupported" if item_count else "absent")


def walk_backplane(ip: str, port: int = 44818, max_slots: int = DEFAULT_MAX_SLOTS,
                   timeout: float = 2.0, delay_s: float = 0.0) -> dict:
    """Identify the module in each backplane slot (0 .. max_slots-1).

    Returns {"modules": [...], "requests": n, "duration_s": s,
             "slot_status": {slot: "module" | "no module (0xNN)" | "no reply"}}.
    `delay_s` is waited between slot requests (scan-profile pacing)."""

    started = time.monotonic()
    result = {"modules": [], "requests": 0, "duration_s": 0.0, "slot_status": {}}

    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)

            s.sendall(_encap(CMD_REGISTER_SESSION, struct.pack("<HH", 1, 0)))
            result["requests"] += 1
            reg = _recv_encap(s)
            h = _encap_header(reg)
            if h is None or h[0] != CMD_REGISTER_SESSION or h[3] != 0:
                return result
            session = h[2]

            try:
                for slot in range(max_slots):
                    if slot and delay_s > 0:
                        time.sleep(delay_s)

                    request = _cpf_unconnected(_build_unconnected_send_identity(slot))
                    s.sendall(_encap(CMD_SEND_RR_DATA, request, session))
                    result["requests"] += 1
                    resp = _recv_encap(s)

                    if not resp:
                        result["slot_status"][slot] = "no reply"
                        break

                    module, status = _parse_identity_reply(_cpf_unconnected_payload(resp))
                    if module:
                        module["slot"] = slot
                        result["modules"].append(module)
                        result["slot_status"][slot] = "module"
                    else:
                        code = f"0x{status:02X}" if status is not None else "malformed"
                        result["slot_status"][slot] = f"no module ({code})"
            finally:
                try:
                    s.sendall(_encap(CMD_UNREGISTER_SESSION, b"", session))
                except OSError:
                    pass

    except OSError:
        pass

    result["duration_s"] = round(time.monotonic() - started, 3)
    return result


def scan_cip_backplane(ip: str, port: int = 44818, max_slots: int = DEFAULT_MAX_SLOTS,
                       timeout: float = 2.0, delay_s: float = 0.0) -> list:
    """Backwards-compatible wrapper: just the list of modules."""
    return walk_backplane(ip, port=port, max_slots=max_slots, timeout=timeout, delay_s=delay_s)["modules"]
