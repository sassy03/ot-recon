# ot_recon/core/protocols/modbus.py
#
# Native, read-only Modbus TCP protocol implementation.
# Uses standard Function Code 43 / 14 (Read Device Identification) to extract
# Vendor Name, Product Code, Revision, and Application Name without brute-forcing registers.

import socket
import struct

from ot_recon.core.protocol_evidence import Rejected

OBJECT_NAMES = {
    0x00: "vendor",
    0x01: "product_code",
    0x02: "firmware",
    0x03: "vendor_url",
    0x04: "product_name",
    0x05: "model",
    0x06: "application_name",
}


def query_modbus_device_id(ip: str, port: int = 502, unit_id: int = 1, timeout: float = 3.0) -> dict:
    """Send Modbus Function Code 43 (0x2B) / MEI 14 (Read Device Identification) to port 502.
    Returns structured dictionary with vendor, model, and firmware version."""
    # Build Modbus MBAP + Encapsulated Interface Transport frame
    # Transaction ID = 1, Protocol = 0, Length = 5, Unit ID
    mbap_hdr = struct.pack(">HHHB", 0x0001, 0x0000, 0x0005, unit_id)
    # Function Code 43, MEI Type 14, Read Device ID code 1 (Basic), Object ID 0
    pdu = struct.pack(">BBBB", 0x2B, 0x0E, 0x01, 0x00)
    req = mbap_hdr + pdu

    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(req)
            resp = s.recv(1024)
    except (socket.timeout, ConnectionRefusedError, OSError):
        return {}

    info = decode_device_id(resp)
    if not info:
        return info
    if "product_name" in info and "model" not in info:
        info["model"] = info["product_name"]
        info["model_from_product_name"] = True
    if not (info.get("vendor") or info.get("model")):
        return Rejected("unsupported")
    info["type"] = "Field Device"
    return info


def decode_device_id(payload):
    """Validate the complete first response before returning any fields."""
    if not payload:
        return Rejected("absent")
    if len(payload) < 9:
        return Rejected("incomplete")
    if payload[2:4] != b"\x00\x00" or payload[7:9] != b"\x2b\x0e":
        return Rejected("unsupported")
    end = 6 + int.from_bytes(payload[4:6], "big")
    if not 14 <= end <= len(payload):
        return Rejected("incomplete")
    if payload[11]:
        # A continuation is outstanding. This client does not assemble pages.
        return Rejected("incomplete")
    offset = 14
    fields = {}
    seen = set()
    for _ in range(payload[13]):
        if offset + 2 > end:
            return Rejected("incomplete")
        object_id, length = payload[offset:offset + 2]
        offset += 2
        if object_id in seen:
            return Rejected("conflicting")
        if offset + length > end:
            return Rejected("incomplete")
        seen.add(object_id)
        name = OBJECT_NAMES.get(object_id)
        if name:
            value = payload[offset:offset + length].decode("latin-1").strip()
            if value:
                fields[name] = value
        offset += length
    if offset != end:
        return Rejected("incomplete")
    return fields or Rejected("unsupported")
