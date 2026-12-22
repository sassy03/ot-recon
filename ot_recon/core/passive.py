# ot_recon/core/passive.py
#
# Passive OT discovery: build the same host model the active pipeline uses,
# from captured traffic alone. Not a single packet is sent, so this is the mode
# to use on a live plant where an active scan has not been authorised yet.
#
# The output is deliberately identical in shape to what parser.parse_results()
# returns, so enrich -> classify -> risk -> CVE -> coverage -> report run
# unchanged. What differs is the evidence: every field here comes from
# something observed on the wire, never from a probe.
#
# Roles are inferred per host port. A packet whose source port is a known
# service port, a privileged port, or one that carried a protocol *reply* is
# treated as that host offering a service; the ephemeral source ports a device
# uses as a client are counted but not reported as services, which is what
# keeps a SCADA server's short-lived connections out of the asset list.

import ipaddress
from collections import Counter
from contextlib import closing

from ot_recon.core import pcap
from ot_recon.core.identity import Observations, capture_time_ns
from ot_recon.core.enricher import load_port_map
from ot_recon.core.protocols import cip


# Nmap-style service names, so enricher.SERVICE_MAP resolves them to the same
# protocols - at the same "High" confidence - an active probe would give.
_SERVICE_BY_PORT = {
    22: "ssh",
    80: "http",
    161: "snmp",
    162: "snmp",
    443: "https",
    102: "iso-tsap",
    502: "mbap",
    2222: "enip",
    4840: "opcua",
    20000: "dnp3",
    44818: "enip",
}

_PROTOCOL_BY_SERVICE = {
    "ssh": "SSH",
    "http": "HTTP",
    "https": "HTTPS",
    "snmp": "SNMP",
    "iso-tsap": "S7",
    "mbap": "Modbus",
    "enip": "EtherNet/IP",
    "opcua": "OPC UA",
    "dnp3": "DNP3",
}

_PRIVILEGED_MAX = 1023

_MODBUS_DEVICE_ID_OBJECTS = {
    0x00: "vendor",
    0x01: "product_code",
    0x02: "firmware",
    0x04: "product_name",
    0x05: "model",
    0x06: "application",
}


def read_capture(path, scope=None, check_cancelled=None):
    """Stream the same file-wide diagnostics to CLI and job callers."""
    stats = pcap.CaptureQuality()
    with closing(pcap.read_packets(path, quality=stats, check_cancelled=check_cancelled)) as packets:
        result = capture(packets, scope=scope)
    quality = stats.summary()
    quality["first_seen"] = capture_time_ns(stats.first_ts_ns)
    quality["last_seen"] = capture_time_ns(stats.last_ts_ns)
    result["quality"] = quality
    return result


def quality_line(quality):
    start, end = quality["first_seen"], quality["last_seen"]
    window = f"{start} to {end}" if start else "no usable timestamps"
    return (f"Capture quality ({quality['format']}): {quality['decoded']}/{quality['records']} "
            f"records decoded, {quality['skipped_records']} skipped, "
            f"{quality['interfaces']} interface(s), {window}")


def _timestamp_ns(packet):
    if "ts_ns" in packet:
        return packet["ts_ns"]
    # Hand-built and older packet dictionaries used zero for untimed records.
    ts = packet.get("ts")
    return round(ts * 1_000_000_000) if ts else None


def analyse(packets, scope=None):
    """Turn captured packets into host dicts only (see capture() for flows)."""

    return capture(packets, scope=scope)["hosts"]


def capture(packets, scope=None):
    """Return {"hosts": [...], "flows": [...]} for captured packets.

    `scope` is an optional iterable of networks; hosts outside all of them are
    left out of the result. Flows are aggregated client -> server conversations
    on service ports, which is what a zone/conduit model is checked against.
    """

    port_map = load_port_map()
    known_ports = set(port_map) | set(_SERVICE_BY_PORT)
    networks = _networks(scope)

    hosts = {}
    flows = {}
    profinet_sources = Counter()

    for packet in packets:
        timestamp = _timestamp_ns(packet)
        interface = packet.get("capture_interface")

        if packet.get("ethertype") == pcap.ETHERTYPE_PROFINET and packet.get("src_mac"):
            profinet_sources[packet["src_mac"]] += 1

        arp = packet.get("arp")
        if arp and arp.get("ip"):
            if not _in_scope(arp["ip"], networks):
                continue
            host = _host(hosts, arp["ip"], timestamp)
            if arp.get("mac"):
                host["_identity"].record("passive:arp", {"mac": arp["mac"]}, capture_time_ns(timestamp), interface=interface)
            if arp.get("mac") and not host["mac"]:
                host["mac"] = arp["mac"]
                _note(host, f"ARP from {arp['mac']}")

        src = packet.get("src")
        port = packet.get("sport")
        transport = packet.get("transport")

        if not src or port is None or transport is None:
            continue

        if not _in_scope(src, networks):
            continue

        host = _host(hosts, src, timestamp)
        host["packets_observed"] += 1

        dst = packet.get("dst")
        dport = packet.get("dport")

        if dst and dport is not None and _in_scope(dst, networks) and _is_unicast(dst) \
                and (dport in known_ports or dport <= _PRIVILEGED_MAX):
            key = (src, dst, dport, transport)
            flow = flows.get(key)
            if flow is None:
                flow = {"src": src, "dst": dst, "port": dport, "transport": transport, "packets": 0}
                flows[key] = flow
            flow["packets"] += 1

        observed = _infer(packet)

        if observed["protocol"] and observed["protocol"] not in host["passive_protocols"]:
            host["passive_protocols"].append(observed["protocol"])

        if observed.get("note"):
            _note(host, observed["note"])

        if observed.get("identity"):
            identity = observed["identity"]
            source = f"passive:{observed['protocol']}:{port}/{transport}"
            host["_identity"].record(source, {**identity, "component_name": identity.get("product_name")},
                                     capture_time_ns(timestamp), interface=interface)
            _apply_identity(host, identity)

        # A reply or a well-known/privileged source port means the host offers
        # this service. Ephemeral source ports without either are client-side
        # chatter and stay out of the service list.
        if not (observed.get("reply") or port in known_ports or port <= _PRIVILEGED_MAX):
            continue

        service = observed.get("service") or _SERVICE_BY_PORT.get(port) or _service_from_port_map(port_map, port)

        entry = host["_ports"].setdefault((port, transport), {"packets": 0, "service": service, "protocol": observed["protocol"]})
        entry["packets"] += 1
        if service:
            entry["service"] = service
        if observed["protocol"]:
            entry["protocol"] = observed["protocol"]

    data = [_finish(host) for host in hosts.values()]

    for host in data:
        if host["mac"] and host["mac"] in profinet_sources:
            host["passive_protocols"] = sorted(set(host["passive_protocols"]) | {"PROFINET"})
            host["evidence"].append(f"PROFINET EtherType observed from {host['mac']}")

    data.sort(key=lambda h: ipaddress.ip_address(h["ip"]))

    return {
        "hosts": data,
        "flows": sorted(flows.values(), key=lambda f: (-f["packets"], f["src"], f["dst"], f["port"])),
    }


def capture_summary(packets_seen, data):
    """Counts the console summary and the scan context share."""

    protocols = Counter()
    for host in data:
        for protocol in host["passive_protocols"]:
            protocols[protocol] += 1

    return {
        "packets_analysed": packets_seen,
        "hosts_seen": len(data),
        "ot_hosts": sum(1 for h in data if h.get("ot_ports")),
        "protocols": dict(protocols),
    }


def _infer(packet):
    """Label one packet from its payload, then fall back to its port."""

    payload = packet.get("payload") or b""
    port = packet["sport"]

    if packet["transport"] == "udp" and len(payload) >= 26 and payload[0:2] == b"\x63\x00":
        identity = _enip_identity(payload)
        if identity:
            return {
                "service": "enip",
                "protocol": "EtherNet/IP",
                "identity": identity,
                "reply": True,
                "note": _identity_note("EtherNet/IP ListIdentity reply", identity),
            }

    if port == 502 and len(payload) >= 10 and payload[2:4] == b"\x00\x00":
        identity = _modbus_device_id(payload)
        if identity:
            return {
                "service": "mbap",
                "protocol": "Modbus",
                "identity": identity,
                "reply": True,
                "note": _identity_note("Modbus device identification reply", identity),
            }
        return {
            "service": "mbap",
            "protocol": "Modbus",
            "identity": None,
            "reply": False,
            "note": None,
        }

    if port == 102 and payload[:1] == b"\x03":
        return {"service": "iso-tsap", "protocol": "S7", "identity": None, "reply": False, "note": "Possible S7 traffic (transport signature only)"}

    if payload[:2] == b"\x05\x64":
        return {"service": None, "protocol": "DNP3", "identity": None, "reply": False, "note": "Possible DNP3 traffic (signature only)"}

    if port == 2404 and payload[:1] == b"\x68":
        return {"service": None, "protocol": "IEC 60870-5-104", "identity": None, "reply": False, "note": "Possible IEC 60870-5-104 traffic (signature only)"}

    if port == 47808 and payload[:1] == b"\x81":
        return {"service": None, "protocol": "BACnet", "identity": None, "reply": False, "note": "Possible BACnet/IP traffic (signature only)"}

    if payload.startswith(b"SSH-"):
        banner = payload.split(b"\r\n")[0].decode("utf-8", errors="replace").strip()
        return {"service": "ssh", "protocol": "SSH", "identity": None, "reply": True, "note": f"SSH banner: {banner}"}

    if payload.startswith((b"HTTP/1.", b"GET ", b"HEAD ", b"POST ")):
        return {"service": "http", "protocol": "HTTP", "identity": None, "reply": payload.startswith(b"HTTP/1."), "note": None}

    return {"service": None, "protocol": None, "identity": None, "reply": False, "note": None}


def _enip_identity(payload):
    """Parse an EtherNet/IP ListIdentity reply into identity attributes."""

    # Only attribute an unambiguous, completely captured identity item.
    if len(payload) < 30 or payload[:2] != b"\x63\x00":
        return None
    if int.from_bytes(payload[2:4], "little") != len(payload) - 24 or any(payload[8:12]):
        return None
    if int.from_bytes(payload[24:26], "little") != 1:
        return None
    item_type = int.from_bytes(payload[26:28], "little")
    item_len = int.from_bytes(payload[28:30], "little")
    if item_type != 0x000C or item_len != len(payload) - 30:
        return None

    value = payload[30:]
    # The counted product name must fit before the final state byte.
    name_offset = 18 + 14
    if len(value) <= name_offset or name_offset + 2 + value[name_offset] != len(value):
        return None

    try:
        return cip.parse_identity_item(value, has_encap_header=True)
    except (IndexError, ValueError):
        return None


def _modbus_device_id(payload):
    """Parse a Modbus/TCP Read Device Identification (0x2B / 0x0E) reply."""

    if len(payload) < 14 or payload[2:4] != b"\x00\x00" or payload[7:9] != b"\x2b\x0e":
        return None
    # Bound reads to the first ADU. A following TCP message cannot supply
    # missing bytes of a truncated object in this one.
    end = 6 + int.from_bytes(payload[4:6], "big")
    if not 14 <= end <= len(payload):
        return None
    offset = 14
    fields = {}
    seen = set()
    for _ in range(payload[13]):
        if offset + 2 > end:
            return None
        object_id, length = payload[offset:offset + 2]
        offset += 2
        if object_id in seen or offset + length > end:
            return None
        seen.add(object_id)
        name = _MODBUS_DEVICE_ID_OBJECTS.get(object_id)
        if name:
            value = payload[offset:offset + length].decode("latin-1").strip()
            if value:
                fields[name] = value
        offset += length
    if offset != end:
        return None

    if not fields:
        return None

    return {
        "vendor": fields.get("vendor"),
        "model": fields.get("model") or fields.get("product_name") or fields.get("product_code"),
        "product_name": fields.get("product_name"),
        "firmware": fields.get("firmware"),
        "serial_number": None,
        "device_type": None,
    }


def _identity_note(label, identity):

    parts = [identity.get("vendor"), identity.get("model") or identity.get("product_name")]

    if identity.get("firmware"):
        parts.append(f"firmware {identity['firmware']}")

    detail = " ".join(str(p) for p in parts if p)

    return f"{label}: {detail}" if detail else label


def _apply_identity(host, identity):

    for field in ("vendor", "model", "firmware", "serial_number", "device_type"):
        value = identity.get(field)
        if value and not host.get(field):
            host[field] = value

    if identity.get("product_name") and not host.get("component_name"):
        host["component_name"] = identity["product_name"]


def _host(hosts, ip, ts):

    host = hosts.get(ip)

    if host is not None:
        if ts is not None:
            if host["_first_seen"] is None or ts < host["_first_seen"]:
                host["_first_seen"] = ts
            if host["_last_seen"] is None or ts > host["_last_seen"]:
                host["_last_seen"] = ts
        return host

    host = {
        "ip": ip,
        "mac": None,
        "vendor": None,
        "model": None,
        "firmware": None,
        "serial_number": None,
        "device_type": None,
        "component_name": None,
        "mlfb": None,
        "keyswitch_mode": None,
        "protection_level": None,
        "protection_raw": None,
        "chassis_modules": [],
        "controller_cpu": None,
        "fingerprint_method": "passive capture",
        "evidence": [],
        "probes": [],
        "passive_protocols": [],
        "packets_observed": 0,
        "_identity": Observations(),
        "_ports": {},
        "_first_seen": ts,
        "_last_seen": ts,
    }
    hosts[ip] = host

    return host


def _finish(host):

    ports = []
    for (port, transport), entry in sorted(host["_ports"].items()):
        ports.append({
            "port": port,
            "transport": transport,
            "state": "open",
            "service": entry.get("service") or "unknown",
            "version": None,
            "observed_packets": entry["packets"],
        })

    finished = {
        "ip": host["ip"],
        "mac": host["mac"],
        "ports": ports,
        "vendor": host["vendor"],
        "model": host["model"],
        "firmware": host["firmware"],
        "serial_number": host["serial_number"],
        "device_type": host["device_type"],
        "component_name": host["component_name"],
        "mlfb": host["mlfb"],
        "keyswitch_mode": host["keyswitch_mode"],
        "protection_level": host["protection_level"],
        "protection_raw": host["protection_raw"],
        "chassis_modules": host["chassis_modules"],
        "controller_cpu": host["controller_cpu"],
        "fingerprint_method": host["fingerprint_method"],
        "evidence": host["evidence"],
        "probes": host["probes"],
        "passive_protocols": sorted(host["passive_protocols"]),
        "packets_observed": host["packets_observed"],
        "first_seen": capture_time_ns(host["_first_seen"]),
        "last_seen": capture_time_ns(host["_last_seen"]),
        "discovery": "passive",
    }

    host["_identity"].attach(finished)
    return finished


def _note(host, message):

    if message and message not in host["evidence"]:
        host["evidence"].append(message)


def _service_from_port_map(port_map, port):

    entry = port_map.get(port)

    return entry.get("protocol") if entry else None


def _networks(scope):
    networks = []

    for item in scope or []:
        try:
            networks.append(ipaddress.ip_network(str(item), strict=False))
        except ValueError:
            continue

    return networks


def _in_scope(ip, networks):

    if not networks:
        return True

    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False

    return any(address in network for network in networks if network.version == address.version)


def _is_unicast(ip):

    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False

    if address.is_multicast or address.is_unspecified or address.is_loopback:
        return False

    return str(address) != "255.255.255.255"
