# ot_recon/core/protocols/s7.py
#
# Native, read-only Siemens S7comm client over RFC 1006 (ISO-on-TCP).
#
# Sends exactly: COTP Connection Request -> S7 Setup Communication -> up to
# five read-only userdata requests. No writes, no PLC control functions.
#
#   SZL 0x0011 / index 0x0000  module identification      -> MLFB, firmware
#   SZL 0x001C / index 0x0000  component identification   -> AS name, serial
#   SZL 0x0424 / index 0x0000  current mode transition    -> CPU state
#   SZL 0x0232 / index 0x0004  protection level           -> protection code
#   SZL 0x0132 / index 0x0004  classic mode selector (S7-300/400 only)
#
# Replies are decoded structurally (S7 header -> userdata parameters -> SZL
# header -> fixed-length records). If a reply is refused, truncated or
# malformed, the affected fields stay None. This module never guesses a
# protection level or mode-selector position from loose bytes.

import socket
import struct
import time

from ot_recon.core.protocol_evidence import Rejected

S7_PROTOCOL_ID = 0x32
ROSCTR_ACK_DATA = 0x03
ROSCTR_USERDATA = 0x07

# High byte of the called TSAP: 0x01 = PG, 0x02 = OP, 0x03 = S7 basic.
CONNECTION_TYPE_PG = 0x01

SZL_MODULE_ID = 0x0011
SZL_COMPONENT_ID = 0x001C
SZL_PROTECTION = 0x0132
SZL_PROTECTION_INDEX = 0x0004

# SZL 0x0132 / 0x0004 field "bart_sch" (mode selector position).
MODE_SELECTOR = {1: "RUN", 2: "RUN-P", 3: "STOP", 4: "MRES"}

# Mode-selector positions in which a programming device may change the
# program or CPU state over the network (subject to password protection).
REMOTE_PROGRAMMABLE_MODES = frozenset({"RUN-P"})

# SZL 0x0132 / 0x0004 field "sch_rel" (protection level in effect).
PROTECTION_TEXT = {
    1: "Level 1 (No Protection / Open)",
    2: "Level 2 (Write Protected)",
    3: "Level 3 (Read/Write Protected)",
}

# S7comm block types used by the read-only block inventory service.
BLOCK_TYPES = {
    0x38: "OB", 0x41: "DB", 0x42: "SDB", 0x43: "FC",
    0x44: "SFC", 0x45: "FB", 0x46: "SFB",
}

# SZL 0x001C record index -> result key.
COMPONENT_FIELDS = {
    0x0001: "as_name",        # automation system name
    0x0002: "module_name",
    0x0003: "plant_id",
    0x0004: "copyright",
    0x0005: "serial_number",
    0x0007: "module_type",
    0x0008: "memory_card_serial_number",
    0x000B: "location_designation",
}

# 5th character of a compact 6ES7 order number -> CPU family.
MLFB_FAMILY = {"5": "S7-1500", "2": "S7-1200", "3": "S7-300", "4": "S7-400"}


def is_remote_programmable(mode) -> bool:
    """True when the reported mode lets a programming device change the
    program / CPU state over the network. Also accepts the pre-1.4
    "REMOTE RUN ..." wording so old snapshots still render correctly."""
    m = str(mode or "").strip().upper()
    return m in REMOTE_PROGRAMMABLE_MODES or "REMOTE" in m


def is_protection_level_1(protection) -> bool:
    """True when a reported S7 protection value is Level 1 / no protection."""
    if protection is None:
        return False
    p_str = str(protection).strip()
    return p_str.casefold() in {"1", "level 1", "no protection", "level 1 (no protection)",
                                PROTECTION_TEXT[1].casefold()}


# --------------------------------------------------------------------------
# Frame builders
# --------------------------------------------------------------------------

_COTP_DT = bytes([0x02, 0xF0, 0x80])   # COTP Data TPDU, EOT set


def _tpkt(payload: bytes) -> bytes:
    return struct.pack(">BBH", 0x03, 0x00, 4 + len(payload)) + payload


def _build_tpkt_cotp_cr(rack: int = 0, slot: int = 1, conn_type: int = CONNECTION_TYPE_PG) -> bytes:
    """RFC 1006 TPKT + ISO 8073 COTP Connection Request (CR)."""
    cotp = bytes([
        0x11,                                        # length indicator (17 bytes follow)
        0xE0,                                        # CR
        0x00, 0x00,                                  # destination reference
        0x00, 0x01,                                  # source reference
        0x00,                                        # class 0
        0xC1, 0x02, 0x01, 0x00,                      # calling TSAP
        0xC2, 0x02, conn_type, (rack * 32) + slot,   # called TSAP
        0xC0, 0x01, 0x0A,                            # TPDU size 1024
    ])
    return _tpkt(cotp)


def _build_s7_setup_comm(pdu_size: int = 480) -> bytes:
    """S7comm Setup Communication job."""
    header = struct.pack(">BBHHHH", S7_PROTOCOL_ID, 0x01, 0x0000, 0x0001, 8, 0)
    params = struct.pack(">BBHHH", 0xF0, 0x00, 1, 1, pdu_size)
    return _tpkt(_COTP_DT + header + params)


def _build_s7_read_var(area: int = 0x81, address: int = 0, length: int = 1, pdu_ref: int = 0x0003) -> bytes:
    """S7comm Read Var job for one S7ANY byte item.

    Used only for a benign, read-only PUT/GET reachability probe. The default
    reads one byte from inputs (area 0x81), address 0. It never sends a write.
    """
    header = struct.pack(">BBHHHH", S7_PROTOCOL_ID, 0x01, 0x0000, pdu_ref, 14, 0)
    item = (
        bytes([0x12, 0x0A, 0x10, 0x02])
        + struct.pack(">HHB", length, 0, area)
        + int(address).to_bytes(3, "big")
    )
    params = bytes([0x04, 0x01]) + item
    return _tpkt(_COTP_DT + header + params)


def _build_s7_userdata(group: int, subfunction: int, data: bytes,
                       pdu_ref: int = 0x0002, length: int = None) -> bytes:
    header = struct.pack(">BBHHHH", S7_PROTOCOL_ID, ROSCTR_USERDATA, 0x0000,
                         pdu_ref, 8, len(data))
    params = bytes([
        0x00, 0x01, 0x12,   # parameter head
        0x04,               # parameter length
        0x11,               # method: request
        0x40 | (group & 0x0F),
        subfunction & 0xFF,
        0x00,               # sequence number
    ])
    return _tpkt(_COTP_DT + header + params + data)


def _build_s7_read_szl(szl_id: int, szl_index: int = 0x0000, pdu_ref: int = 0x0002) -> bytes:
    """S7comm userdata job: CPU functions / Read SZL."""
    data = struct.pack(">BBHHH", 0xFF, 0x09, 4, szl_id, szl_index)
    return _build_s7_userdata(0x04, 0x01, data, pdu_ref=pdu_ref)


def _build_s7_list_blocks(pdu_ref: int = 0x0006) -> bytes:
    """Read-only block functions: list block counts for every type."""
    return _build_s7_userdata(0x03, 0x01, b"\x0A\x00\x00\x00", pdu_ref=pdu_ref)


def _build_s7_list_blocks_of_type(block_type: int, pdu_ref: int = 0x0007) -> bytes:
    """Read-only block functions: list block numbers for one type."""
    data = struct.pack(">BBHBB", 0xFF, 0x09, 2, 0x30, block_type & 0xFF)
    return _build_s7_userdata(0x03, 0x02, data, pdu_ref=pdu_ref)


def _build_s7_userdata_followup(group: int, subfunction: int, sequence: int,
                                pdu_ref: int = 0x0008) -> bytes:
    """Follow-up request for a multi-PDU userdata answer (block list)."""
    header = struct.pack(">BBHHHH", S7_PROTOCOL_ID, ROSCTR_USERDATA, 0x0000,
                         pdu_ref, 12, 4)
    params = struct.pack(">BBBBBBBBBBBB",
                         0x00, 0x01, 0x12, 0x08,
                         0x12, 0x40 | (group & 0x0F), subfunction & 0xFF,
                         sequence & 0xFF, 0x00, 0x00, 0x00, 0x00)
    data = b"\x0A\x00\x00\x00"
    return _tpkt(_COTP_DT + header + params + data)


# --------------------------------------------------------------------------
# Receiving and decoding
# --------------------------------------------------------------------------

def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def _recv_tpkt(sock: socket.socket) -> bytes:
    """Read one complete TPKT frame, or b"" if it is short or malformed."""
    hdr = _recv_exact(sock, 4)
    if len(hdr) < 4 or hdr[0] != 0x03:
        return b""
    total = struct.unpack(">H", hdr[2:4])[0]
    if total < 7:
        return b""
    body = _recv_exact(sock, total - 4)
    if len(body) < total - 4:
        return b""
    return hdr + body


def _s7_header(resp: bytes):
    """Decode the S7 header of a COTP DT frame.
    Returns (rosctr, param_offset, param_len, data_len) or None."""
    if len(resp) < 17 or resp[5] != 0xF0 or resp[7] != S7_PROTOCOL_ID:
        return None
    rosctr = resp[8]
    par_len, data_len = struct.unpack_from(">HH", resp, 13)
    header_len = 12 if rosctr in (0x02, ROSCTR_ACK_DATA) else 10
    par_off = 7 + header_len
    if len(resp) < par_off + par_len:
        return None
    return rosctr, par_off, par_len, data_len


def _setup_comm_ok(resp: bytes) -> bool:
    h = _s7_header(resp)
    if h is None or h[0] != ROSCTR_ACK_DATA:
        return False
    return resp[17] == 0 and resp[18] == 0   # error class / error code


def _szl_records(resp: bytes, expected_id: int = None):
    """Decode a Read-SZL reply.

    Returns (szl_id, szl_index, [record, ...]) or None when the reply is not
    a successful SZL answer. Only records fully present in this PDU are
    returned. Reject partial lists rather than accepting a prefix as identity."""

    h = _s7_header(resp)
    if h is None or h[0] != ROSCTR_USERDATA:
        return None
    _, par_off, par_len, data_len = h

    # Userdata response parameters:
    #   00 01 12 | plen | method | type/group | subfunc | seq | dur | last | error(2)
    if par_len < 12:
        return None
    if resp[par_off + 4] != 0x12:              # not a response
        return None
    if (resp[par_off + 5] & 0x0F) != 0x04 or resp[par_off + 6] != 0x01:
        return None                            # not CPU functions / Read SZL
    if struct.unpack_from(">H", resp, par_off + 10)[0] != 0:
        return None                            # CPU reported an error

    d = par_off + par_len
    if data_len < 12 or len(resp) < d + data_len or resp[d:d + 2] != b"\xff\x09":
        return None

    szl_id, szl_index, rec_len, count = struct.unpack_from(">HHHH", resp, d + 4)
    if expected_id is not None and (szl_id & 0x0FFF) != (expected_id & 0x0FFF):
        return None
    if rec_len == 0:
        return szl_id, szl_index, []

    base = d + 12
    octets = struct.unpack_from(">H", resp, d + 2)[0]
    if not 8 <= octets <= data_len - 4:
        return None
    available = (octets - 8) // rec_len
    if available != count or (octets - 8) % rec_len:
        return None
    records = [resp[base + i * rec_len: base + (i + 1) * rec_len] for i in range(count)]
    return szl_id, szl_index, records


def _szl_reply_diagnostic(resp: bytes) -> dict:
    """Explain a reply the field decoder could not use; never infer state."""
    h = _s7_header(resp)
    if h is None or h[0] != ROSCTR_USERDATA:
        return {"status": "unrecognized_reply"}
    _, par_off, par_len, data_len = h
    param = resp[par_off:par_off + par_len]
    if (len(param) < 12 or param[:3] != b"\x00\x01\x12"
            or param[4] != 0x12 or (param[5] & 0x0F) != 0x04
            or param[6] != 0x01):
        return {"status": "unrecognized_reply"}
    error = struct.unpack_from(">H", param, 10)[0]
    if error:
        return {"status": "refused", "userdata_error": f"0x{error:04X}"}
    data_off = par_off + par_len
    if data_len < 4 or len(resp) < data_off + data_len:
        return {"status": "unrecognized_reply"}
    return_code = resp[data_off]
    if return_code != 0xFF:
        return {"status": "refused", "return_code": f"0x{return_code:02X}"}
    if data_len >= 12:
        octets, _, _, width, count = struct.unpack_from(">5H", resp, data_off + 2)
        if octets > data_len - 4 or octets < 8 + width * count:
            return {"status": "incomplete"}
    return {"status": "unrecognized_reply"}


def _text(raw: bytes):
    value = raw.split(b"\x00", 1)[0].decode("latin-1", errors="replace").strip()
    return value if value and value.isprintable() else None


def _model_family(mlfb):
    compact = (mlfb or "").replace(" ", "").upper()
    if compact.startswith("6ES7") and len(compact) > 4:
        return MLFB_FAMILY.get(compact[4])
    return None


# --------------------------------------------------------------------------
# SZL parsers - each returns True if the reply was a valid answer
# --------------------------------------------------------------------------

def _parse_szl_0011(resp: bytes, res: dict) -> bool:
    """Keep installed firmware, bootloader and basic hardware separate."""
    parsed = _szl_records(resp, SZL_MODULE_ID)
    if parsed is None:
        return False
    records = {}
    for record in parsed[2]:
        if len(record) == 28:
            record_id = struct.unpack_from(">H", record)[0]
            records.setdefault(record_id, []).append(record)

    def one(record_id, decode):
        values = {decode(record) for record in records.get(record_id, ())}
        return next(iter(values)) if len(values) == 1 else None

    def version(record):
        if record[24] != ord("V") or not any(record[25:28]):
            return None
        return "V" + ".".join(str(part) for part in record[25:28])

    catalog = one(0x0001, lambda r: _text(r[2:22]))
    hardware = one(0x0006, lambda r: _text(r[2:22]))
    if catalog or hardware:
        res["mlfb"] = res["model"] = catalog or hardware
        res["mlfb_record_id"] = "0x0001" if catalog else "0x0006"
        res["model_family"] = _model_family(res["mlfb"])
    if hardware:
        res["basic_hardware_order_number"] = hardware

    for record_id, key in ((0x0007, "firmware"), (0x0081, "bootloader")):
        value = one(record_id, version)
        if value:
            res[key] = value
            res[key + "_source"] = {"szl_id": "0x0011", "record_id": f"0x{record_id:04X}"}
    return bool(res.get("mlfb"))


def _parse_szl_001c(resp: bytes, res: dict) -> bool:
    """Component identification. Records: index(2) | text(32)."""

    parsed = _szl_records(resp, SZL_COMPONENT_ID)
    if parsed is None:
        return False

    for rec in parsed[2]:
        if len(rec) < 4:
            continue
        key = COMPONENT_FIELDS.get(struct.unpack_from(">H", rec, 0)[0])
        if key:
            value = _text(rec[2:])
            if value:
                if key in ("as_name", "module_name", "module_type"):
                    res.setdefault("component_records", []).append((key, value))
                res[key] = value

    res["component_name"] = res.get("as_name") or res.get("module_name")
    return True


SZL_MODE_TRANSITION = 0x0424
_MODE_LABELS = {
    1: "STOP (update)", 2: "STOP (memory reset)", 3: "STOP (self initialization)",
    4: "STOP (internal)", 5: "Startup (complete restart)", 7: "Restart", 8: "RUN",
    10: "HOLD", 13: "DEFECT",
}
_MODE_STATE = {
    1: "STOP", 2: "STOP", 3: "STOP", 4: "STOP",
    5: "STARTUP", 7: "STARTUP", 8: "RUN", 10: "HOLD", 13: "DEFECT",
}


def _parse_szl_0424(resp: bytes, res: dict) -> bool:
    """Decode the current mode transition reported by SZL 0x0424.

    The low nibble is the current mode. This is the CPU's reported state since
    the last transition, not a separate live poll.
    """
    parsed = _szl_records(resp, SZL_MODE_TRANSITION)
    if parsed is None or parsed[:2] != (SZL_MODE_TRANSITION, 0):
        return False
    _, offset, plen, dlen = _s7_header(resp)
    data = resp[offset + plen:offset + plen + dlen]
    if (resp[offset + 9] != 0 or len(data) < 32
            or struct.unpack_from(">H", data, 2)[0] < 28
            or len(parsed[2]) < 1 or len(parsed[2][0]) < 4):
        return False
    record = parsed[2][0]
    mode = record[3]
    requested, previous = mode & 0x0F, mode >> 4
    res["cpu_state"] = _MODE_STATE.get(requested, "UNKNOWN" if requested else None)
    res["operating_mode_transition"] = {
        "szl_id": "0x0424", "request_index": "0x0000",
        "event_id": f"0x{int.from_bytes(record[:2], 'big'):04X}",
        "mode_byte": f"0x{mode:02X}",
        "requested_mode": {"code": f"0x{requested:X}", "label": _MODE_LABELS.get(requested)},
        "previous_mode": {"code": f"0x{previous:X}", "label": _MODE_LABELS.get(previous)},
    }
    return True


SZL_CURRENT_PROTECTION = 0x0232
SZL_CURRENT_PROTECTION_INDEX = 4


def _parse_current_protection(resp: bytes, res: dict) -> bool:
    """Decode SZL 0x0232/0x0004 protection fields when the CPU answers."""
    parsed = _szl_records(resp, SZL_CURRENT_PROTECTION)
    if parsed is None or parsed[:2] != (SZL_CURRENT_PROTECTION, SZL_CURRENT_PROTECTION_INDEX):
        return False
    if not parsed[2] or len(parsed[2][0]) < 10:
        return False
    rec = parsed[2][0]
    index, sch_schal, sch_par, current, bart_sch = struct.unpack_from(">5H", rec)
    if index != SZL_CURRENT_PROTECTION_INDEX:
        return False
    res["current_protection"] = {
        "szl_id": "0x0232", "request_index": "0x0004", "field": "sch_rel",
        "raw_code": current, "status": "reported" if current else "indeterminate",
        "sch_schal": sch_schal, "sch_par": sch_par, "bart_sch": bart_sch,
    }
    if current in PROTECTION_TEXT:
        res["protection_level"] = PROTECTION_TEXT[current]
        res["protection_level_num"] = current
    return True


def _parse_szl_0132(resp: bytes, res: dict) -> bool:
    """Protection / mode selector (SZL 0x0132, index 0x0004). Record:
    index | sch_schal | sch_par | sch_rel | bart_sch | anl_sch | ...
    Only set when the CPU actually returns this record; CPUs that do not
    support it leave both fields None."""

    parsed = _szl_records(resp, SZL_PROTECTION)
    if parsed is None or parsed[1] != SZL_PROTECTION_INDEX:
        return False
    # Do not interpret a newer family with the classic selector/access map.
    if res.get("model_family") in {"S7-1200", "S7-1500"}:
        return False

    for rec in parsed[2]:
        if len(rec) < 10:
            continue
        index, sch_schal, sch_par, sch_rel, bart_sch = struct.unpack_from(">HHHHH", rec, 0)
        if index != SZL_PROTECTION_INDEX:
            continue

        res["protection_raw"] = {
            "sch_schal": sch_schal,   # protection level set by the mode selector
            "sch_par": sch_par,       # password protection level (0 = none)
            "sch_rel": sch_rel,       # protection level in effect
            "bart_sch": bart_sch,     # mode selector position
        }
        if sch_rel in PROTECTION_TEXT:
            res["protection_level"] = PROTECTION_TEXT[sch_rel]
            res["protection_level_num"] = sch_rel
        mode = MODE_SELECTOR.get(bart_sch)
        if mode:
            res["keyswitch_mode"] = mode
        return True

    return False


def _userdata_payload(resp: bytes, group: int, subfunction: int):
    """Return (payload, meta, error) for a block/userdata response."""
    if not resp:
        return None, {}, {"status": "no_reply"}
    h = _s7_header(resp)
    if h is None or h[0] != ROSCTR_USERDATA:
        return None, {}, {"status": "unrecognized_reply"}
    _, par_off, par_len, data_len = h
    if par_len < 12 or resp[par_off + 4] != 0x12:
        return None, {}, {"status": "unrecognized_reply"}
    if ((resp[par_off + 5] & 0x0F) != (group & 0x0F)
            or resp[par_off + 6] != (subfunction & 0xFF)):
        return None, {}, {"status": "unrecognized_reply"}
    error = struct.unpack_from(">H", resp, par_off + 10)[0]
    if error:
        return None, {}, {"status": "refused", "userdata_error": f"0x{error:04X}"}
    meta = {"sequence": resp[par_off + 7], "last": resp[par_off + 9]}
    d = par_off + par_len
    if data_len < 4 or len(resp) < d + 4 or resp[d] != 0xFF:
        if data_len >= 1 and len(resp) > d:
            return None, meta, {"status": "refused", "return_code": f"0x{resp[d]:02X}"}
        return None, meta, {"status": "unrecognized_reply"}
    transport = resp[d + 1]
    length = struct.unpack_from(">H", resp, d + 2)[0]
    byte_len = length // 8 if transport == 0x04 else length
    start = d + 4
    if start + byte_len > len(resp):
        return None, meta, {"status": "unrecognized_reply"}
    return resp[start:start + byte_len], meta, None


def _parse_list_blocks_payload(payload: bytes) -> dict:
    counts = {}
    for off in range(0, len(payload) - 3, 4):
        block_type = payload[off + 1]
        count = struct.unpack_from(">H", payload, off + 2)[0]
        name = BLOCK_TYPES.get(block_type, f"0x{block_type:02X}")
        counts[name] = count
    return counts


def _parse_block_number_payload(payload: bytes):
    entries = []
    for off in range(0, len(payload) - 3, 4):
        entries.append(struct.unpack_from(">H", payload, off)[0])
    return entries


def _parse_read_var_data(resp: bytes) -> dict:
    """Decode one Read Var data item, returning raw bytes on success."""
    if not resp:
        return {"status": "no_reply", "message": "no S7 reply received"}
    h = _s7_header(resp)
    if h is None or h[0] != ROSCTR_ACK_DATA or len(resp) < 19:
        return {"status": "unrecognized_reply", "message": "reply is not an S7 ACK_DATA frame"}
    _, par_off, par_len, data_len = h
    err_class, err_code = resp[17], resp[18]
    if err_class or err_code:
        combined = (err_class << 8) | err_code
        return {
            "status": "blocked" if combined in _PARAM_BLOCK_ERROR_TEXT else "error",
            "error": f"0x{combined:04X}",
            "message": _PARAM_BLOCK_ERROR_TEXT.get(combined, f"S7 header error 0x{combined:04X}"),
        }
    if par_len < 2 or par_off + par_len > len(resp) or resp[par_off] != 0x04:
        return {"status": "unrecognized_reply", "message": "reply is not a Read Var response"}
    d = par_off + par_len
    if data_len < 4 or len(resp) < d + 4:
        return {"status": "unrecognized_reply", "message": "Read Var data item is missing"}
    rc = resp[d]
    if rc != 0xFF:
        return {
            "status": "blocked" if rc == 0x03 else "error",
            "item_return_code_hex": f"0x{rc:02X}",
            "message": _READ_VAR_RETURN_TEXT.get(rc, f"item return code 0x{rc:02X}"),
        }
    transport = resp[d + 1]
    length = struct.unpack_from(">H", resp, d + 2)[0]
    byte_len = length // 8 if transport == 0x04 else length
    start = d + 4
    if start + byte_len > len(resp):
        return {"status": "unrecognized_reply", "message": "Read Var data is truncated"}
    return {"status": "ok", "data": resp[start:start + byte_len],
            "transport_size": transport, "length": length}


def probe_read_db(ip: str, db_number: int, start: int = 0, length: int = 16,
                  port: int = 102, timeout: float = 3.0,
                  rack: int = 0, slot: int = 1) -> dict:
    """Read raw bytes from one non-optimized S7 data block (read-only).

    Uses classic S7 Read Var (area 0x84 = DB). S7-1200/1500 need PUT/GET
    enabled, and optimized DBs refuse byte-offset reads.
    """
    if not 1 <= db_number <= 65535:
        raise ValueError("DB number must be 1..65535")
    if start < 0 or length < 1:
        raise ValueError("start must be >= 0 and length must be >= 1")
    result = {"db": db_number, "start": start, "length": length,
              "status": "no_reply", "data_hex": "", "bytes_read": 0}
    data = bytearray()
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(_build_tpkt_cotp_cr(rack=rack, slot=slot))
            resp = _recv_tpkt(s)
            if len(resp) < 6 or resp[5] != 0xD0:
                result["stage"] = "cotp"
                return result
            s.sendall(_build_s7_setup_comm())
            if not _setup_comm_ok(_recv_tpkt(s)):
                result["stage"] = "setup_communication"
                return result
            offset = 0
            while offset < length:
                chunk = min(200, length - offset)
                addr = (db_number << 16) | (start + offset)
                s.sendall(_build_s7_read_var(area=0x84, address=addr,
                                             length=chunk, pdu_ref=0x0010 + offset))
                part = _parse_read_var_data(_recv_tpkt(s))
                if part.get("status") != "ok":
                    result.update({k: v for k, v in part.items() if k != "data"})
                    result["bytes_read"] = len(data)
                    result["data_hex"] = data.hex()
                    return result
                data.extend(part["data"])
                offset += chunk
            result.update({"status": "ok", "data_hex": data.hex(),
                           "bytes_read": len(data)})
    except OSError as e:
        result["message"] = str(e)
    return result


def list_blocks(ip: str, port: int = 102, timeout: float = 3.0,
                rack: int = 0, slot: int = 1) -> dict:
    """Read-only block inventory: counts per type and block numbers."""
    result = {"status": "no_reply", "counts": {}, "blocks": {},
              "requests": 0, "duration_s": 0.0}
    started = time.monotonic()
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(_build_tpkt_cotp_cr(rack=rack, slot=slot))
            result["requests"] += 1
            resp = _recv_tpkt(s)
            if len(resp) < 6 or resp[5] != 0xD0:
                result["stage"] = "cotp"
                return result
            s.sendall(_build_s7_setup_comm())
            result["requests"] += 1
            if not _setup_comm_ok(_recv_tpkt(s)):
                result["stage"] = "setup_communication"
                return result
            s.sendall(_build_s7_list_blocks())
            result["requests"] += 1
            payload, meta, error = _userdata_payload(_recv_tpkt(s), 3, 1)
            if error:
                result.update(error)
                return result
            counts = _parse_list_blocks_payload(payload)
            result["counts"] = counts
            result["blocks"] = {name: [] for name in counts}
            for block_type, name in BLOCK_TYPES.items():
                if not counts.get(name):
                    continue
                s.sendall(_build_s7_list_blocks_of_type(block_type))
                result["requests"] += 1
                payload, meta, error = _userdata_payload(_recv_tpkt(s), 3, 2)
                if error:
                    result.setdefault("block_errors", {})[name] = error
                    continue
                numbers = _parse_block_number_payload(payload)
                followups = 0
                while meta.get("last") and followups < 50:
                    s.sendall(_build_s7_userdata_followup(3, 2, meta.get("sequence", 0)))
                    result["requests"] += 1
                    payload, meta, error = _userdata_payload(_recv_tpkt(s), 3, 2)
                    if error:
                        break
                    numbers.extend(_parse_block_number_payload(payload))
                    followups += 1
                result["blocks"][name] = numbers
            result["status"] = "ok"
    except OSError as e:
        result["message"] = str(e)
    result["duration_s"] = round(time.monotonic() - started, 3)
    return result


_READ_VAR_RETURN_TEXT = {
    0x00: "reserved",
    0x01: "hardware error",
    0x03: "access to the object not allowed (PUT/GET disabled or protection blocks it)",
    0x05: "invalid address",
    0x06: "data type not supported",
    0x07: "data type inconsistent",
    0x0A: "object does not exist",
    0xFF: "success",
}

_PARAM_BLOCK_ERROR_TEXT = {
    0x8103: "object access not allowed (protection blocks the request)",
    0x8104: "service not enabled or not supported (PUT/GET disabled on the CPU)",
}


def _parse_read_var_reply(resp: bytes) -> dict:
    """Classify a Read Var reply without ever treating it as an exploit result.

    The probe only tells us whether the CPU accepts the read-only PUT/GET
    request path. It never sends malformed requests or changes PLC state.
    """
    if not resp:
        return {"status": "no_reply", "message": "no S7 reply received"}

    h = _s7_header(resp)
    if h is None or h[0] != ROSCTR_ACK_DATA:
        return {"status": "unrecognized_reply", "message": "reply is not an S7 ACK_DATA frame"}

    _, par_off, par_len, data_len = h

    if len(resp) < 19:
        return {"status": "unrecognized_reply", "message": "S7 header is truncated"}

    err_class, err_code = resp[17], resp[18]
    if err_class or err_code:
        combined = (err_class << 8) | err_code
        status = "blocked" if combined in _PARAM_BLOCK_ERROR_TEXT else "error"
        message = _PARAM_BLOCK_ERROR_TEXT.get(
            combined,
            f"S7 header error 0x{combined:04X}",
        )
        return {
            "status": status,
            "error_class": err_class,
            "error_code": err_code,
            "error": f"0x{combined:04X}",
            "message": message,
        }

    if par_len < 2 or par_off + par_len > len(resp) or resp[par_off] != 0x04:
        return {"status": "unrecognized_reply", "message": "reply is not a Read Var response"}

    data_off = par_off + par_len
    if data_len < 1 or len(resp) <= data_off:
        return {"status": "unrecognized_reply", "message": "Read Var data item is missing"}

    item_rc = resp[data_off]
    message = _READ_VAR_RETURN_TEXT.get(item_rc, f"unknown item return code 0x{item_rc:02X}")

    if item_rc == 0xFF:
        status = "allowed"
    elif item_rc == 0x03:
        status = "blocked"
    elif item_rc in (0x05, 0x06, 0x07, 0x0A):
        status = "service_reachable"
    else:
        status = "error"

    return {
        "status": status,
        "item_return_code": item_rc,
        "item_return_code_hex": f"0x{item_rc:02X}",
        "message": message,
    }


def probe_put_get(ip: str, port: int = 102, timeout: float = 3.0,
                  rack: int = 0, slot: int = 1) -> dict:
    """Read-only PUT/GET reachability check for an S7 CPU.

    Performs COTP connect, S7 Setup Communication and one Read Var request for
    input byte I0.0. It sends no write and no malformed frame. Returns a dict
    with status allowed / service_reachable / blocked / error / no_reply /
    unrecognized_reply. The caller must interpret this as exposure evidence,
    not as proof that a vulnerability can be exploited.
    """
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)

            s.sendall(_build_tpkt_cotp_cr(rack=rack, slot=slot))
            resp = _recv_tpkt(s)
            if len(resp) < 6 or resp[5] != 0xD0:
                return {"status": "no_reply", "stage": "cotp",
                        "message": "no COTP Connection Confirm"}

            s.sendall(_build_s7_setup_comm())
            if not _setup_comm_ok(_recv_tpkt(s)):
                return {"status": "no_reply", "stage": "setup_communication",
                        "message": "S7 Setup Communication was refused or missing"}

            s.sendall(_build_s7_read_var(area=0x81, address=0, length=1))
            result = _parse_read_var_reply(_recv_tpkt(s))
            result["probe"] = "Read Var inputs I0.0 (1 byte, read-only)"
            return result
    except OSError as e:
        return {"status": "no_reply", "message": str(e)}


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------

_SZL_READS = (
    (SZL_MODULE_ID, 0x0000, 2, _parse_szl_0011),
    (SZL_COMPONENT_ID, 0x0000, 3, _parse_szl_001c),
    (SZL_MODE_TRANSITION, 0x0000, 4, _parse_szl_0424),
    (SZL_CURRENT_PROTECTION, SZL_CURRENT_PROTECTION_INDEX, 5, _parse_current_protection),
    (SZL_PROTECTION, SZL_PROTECTION_INDEX, 6, _parse_szl_0132),
)


def query_s7_info(ip: str, port: int = 102, timeout: float = 3.0, slots=(1, 2)) -> dict:
    """Identify a Siemens CPU on TCP 102. Tries rack 0 / slot 1 (S7-1200/1500)
    then slot 2 (S7-300/400). Returns {} if the device cannot be identified."""
    rejected = {}
    for slot in slots:
        info = _try_query_s7(ip, port, timeout=timeout, rack=0, slot=slot)
        if info:
            info["rack"] = 0
            info["slot"] = slot
            return info
        if isinstance(info, Rejected):
            rejected = info
    return rejected


def _try_query_s7(ip: str, port: int, timeout: float, rack: int, slot: int) -> dict:
    started = time.monotonic()
    requests = 0

    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)

            s.sendall(_build_tpkt_cotp_cr(rack=rack, slot=slot))
            requests += 1
            resp = _recv_tpkt(s)
            if len(resp) < 6 or resp[5] != 0xD0:      # COTP Connection Confirm
                return {}

            s.sendall(_build_s7_setup_comm())
            requests += 1
            if not _setup_comm_ok(_recv_tpkt(s)):
                return {}

            res = {
                "vendor": "Siemens",
                "type": "PLC",
                "mlfb": None,
                "model": None,
                "model_family": None,
                "firmware": None,
                "component_name": None,
                "keyswitch_mode": None,
                "protection_level": None,
                "cpu_state": None,
                "szl_status": {},
                "szl_diagnostics": {},
            }

            for szl_id, index, pdu_ref, parser in _SZL_READS:
                if szl_id == SZL_PROTECTION:
                    # 0x0132 carries the classic selector map. S7-1200/1500
                    # have no physical mode selector and use 0x0424 above.
                    if res.get("model_family") not in {"S7-300", "S7-400"}:
                        res["szl_status"]["0x0132"] = "not_attempted"
                        continue
                key = f"0x{szl_id:04X}"
                try:
                    s.sendall(_build_s7_read_szl(szl_id, index, pdu_ref))
                    requests += 1
                    reply = _recv_tpkt(s)
                except OSError:
                    res["szl_status"][key] = "no_reply"
                    break

                if not reply:
                    res["szl_status"][key] = "no_reply"
                    break

                try:
                    ok = parser(reply, res)
                except (struct.error, IndexError):
                    ok = False
                if ok:
                    res["szl_status"][key] = "ok"
                else:
                    diagnostic = _szl_reply_diagnostic(reply)
                    res["szl_status"][key] = diagnostic["status"]
                    res["szl_diagnostics"][key] = diagnostic

                # Not identifiable -> stop rather than send more requests.
                if szl_id == SZL_MODULE_ID and not res["mlfb"]:
                    break

            res["requests"] = requests
            res["duration_s"] = round(time.monotonic() - started, 3)
            if res["mlfb"]:
                return res
            state = res["szl_status"].get("0x0011")
            if state == "no_reply":
                return {}
            return Rejected("incomplete" if state == "incomplete" else "unsupported")

    except OSError:   # includes socket.timeout and ConnectionRefusedError
        return {}
