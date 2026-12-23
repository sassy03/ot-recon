import subprocess
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from ot_recon.core.paths import DATA_DIR
from ot_recon.core import runner, vendors, protocol_evidence as metadata
from ot_recon.core.identity import Observations
from ot_recon.core.protocols import cip, s7, modbus

# Fingerprinting is I/O/subprocess-bound (nmap scripts + HTTP probes), so a
# thread pool is the right concurrency tool here - no need for
# multiprocessing overhead. Cap the default so we don't spawn an
# unreasonable number of concurrent nmap processes on large subnets.
DEFAULT_WORKERS = 10

# Path to the custom B&R NSE script shipped with this project.
BR_NSE_SCRIPT = str(DATA_DIR / "nse" / "br-info.nse")

_print_lock = threading.Lock()

# Raw probe output kept as evidence is capped so snapshots/reports stay small.
MAX_EVIDENCE_CHARS = 4000

# Upper bound on the pause between native-probe requests derived from the
# profile's --scan-delay, so a typo like "10m" cannot stall a scan.
MAX_NATIVE_DELAY_S = 2.0
_DURATION_UNITS = {"ms": 0.001, "s": 1.0, "m": 60.0, "h": 3600.0}


def _log(msg):
    with _print_lock:
        print(msg)


def _pacing_delay_s(pacing):
    """Seconds to wait between native-protocol requests, taken from the
    profile's nmap pacing flags (e.g. ['-T2', '--scan-delay', '200ms']).
    nmap treats a bare number as seconds. 0.0 when absent or unparsable."""

    args = list(pacing or [])
    try:
        value = args[args.index("--scan-delay") + 1]
    except (ValueError, IndexError):
        return 0.0

    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*(ms|s|m|h)?\s*", str(value))
    if not m:
        return 0.0

    seconds = float(m.group(1)) * _DURATION_UNITS[m.group(2) or "s"]
    return min(seconds, MAX_NATIVE_DELAY_S)


# Every active probe the tool can send, in one place. Shared by the real
# run and by --dry-run, so the plan shown to the operator is exactly what
# would execute. "version_detect" probes use nmap -sV (service detection).
PROBES = {
    "s7-info": {
        "ports": "102", "scripts": "s7-info", "version_detect": True,
        "applies": "an S7 service was found on port 102",
    },
    "http-title": {
        "ports": "80,443", "scripts": "http-title,ssl-cert", "version_detect": True,
        "applies": "an HTTP service was found",
    },
    "enip-info": {
        "ports": "44818", "scripts": "enip-info", "version_detect": False,
        "applies": "an EtherNet/IP service was found on port 44818",
    },
    "br-info": {
        "ports": "80,81,8084", "scripts": BR_NSE_SCRIPT, "version_detect": False,
        "applies": "an HTTP / B&R web service (80, 81, 8084) was found",
    },
}


def build_probe_cmd(name, ip, ports=None, pacing=None, version_intensity=None):
    """The exact nmap command for one probe.

    -Pn: discovery already proved the host is alive this run, so each probe
    skips nmap's own host-discovery step rather than sending redundant
    packets to a possibly fragile device before every probe."""

    spec = PROBES[name]
    cmd = ["nmap", "-n", "-Pn", ip] + list(pacing or []) + ["-p", ports or spec["ports"]]

    if spec["version_detect"]:
        cmd.append("-sV")
        if version_intensity is not None:
            cmd += ["--version-intensity", str(version_intensity)]

    cmd += ["--script", spec["scripts"]]
    return cmd


def _script_produced_data(output):
    # nmap prints NSE script results as lines starting with "|" / "|_".
    return any(line.startswith("|") for line in (output or "").splitlines())


def _run_probe(host, name, cmd, timeout, verbose, ports=""):
    """Run one probe through the audited runner and record exactly what
    happened on host["probes"] (the evidence trail the report shows).

    Returns the probe's stdout, or "" if it failed - callers then simply
    find nothing to parse, exactly as before. Never raises."""

    record = {
        "probe": name,
        "ports": ports,
        "command": " ".join(str(c) for c in cmd),
        "status": "error",
        "returncode": None,
        "duration_s": None,
        "output": "",
        "error": None,
    }
    started = time.time()
    output = ""

    try:
        result = runner.run(cmd, purpose=f"fingerprint:{name}",
                            capture_output=True, text=True, timeout=timeout)
        output = result.stdout or ""
        rc = result.returncode if isinstance(result.returncode, int) else 0
        record["returncode"] = rc

        if rc != 0:
            record["status"] = "error"
            record["error"] = (getattr(result, "stderr", "") or f"nmap exited with status {rc}").strip()[:300]
        elif _script_produced_data(output):
            record["status"] = "data"
        else:
            record["status"] = "no_data"

    except subprocess.TimeoutExpired:
        record["status"] = "timeout"
        record["error"] = f"no result within {timeout}s"
        if verbose:
            _log(f"[-] {host['ip']}: {name} probe timed out after {timeout}s")
    except Exception as e:
        record["status"] = "error"
        record["error"] = str(e)[:300]
        if verbose:
            _log(f"[-] {host['ip']}: {name} probe failed ({e})")

    record["duration_s"] = round(time.time() - started, 2)
    record["output"] = output[:MAX_EVIDENCE_CHARS]
    if len(output) > MAX_EVIDENCE_CHARS:
        record["output"] += "\n[... truncated ...]"

    host.setdefault("probes", []).append(record)
    return output


def _fingerprint_host(host, verbose=False, script_timeout=30, pacing=None,
                      version_intensity=None, deep_inspection=False):

    observations = Observations()
    host.pop("protocol_evidence", None)
    host["evidence"] = []
    host["probes"] = []
    host["vendor"] = None
    host["model"] = None
    host["firmware"] = None
    host["fingerprint_method"] = "none"
    host["mlfb"] = None
    host.pop("s7_current_protection", None)
    for name in ("szl_status", "szl_diagnostics", "installed_firmware", "firmware_source",
                 "bootloader", "bootloader_source", "basic_hardware_order_number",
                 "memory_card_serial_number", "operating_mode_transition"):
        host.pop(f"s7_{name}", None)
    host["component_name"] = None
    host["serial_number"] = None
    host["keyswitch_mode"] = None
    host["protection_level"] = None
    host["protection_raw"] = None
    host["s7_cpu_state"] = None
    host["rockwell_keyswitch"] = None
    host["cip_device_state"] = None
    host["chassis_modules"] = []
    host["controller_cpu"] = None

    ip = host["ip"]

    protocols = [
        p["protocol"]
        for p in host.get("ot_ports", [])
        if p.get("state", "open") == "open"
    ]

    #
    # Siemens Controller
    #
    if "S7" in protocols:
        s7_handled = False
        if deep_inspection:
            try:
                # 1. Primary: Native read-only S7comm SZL inspection
                #    (0x0011 module id, 0x001C component id, 0x0132/idx 4 protection)
                s7_data = s7.query_s7_info(ip, timeout=min(script_timeout, 1.5))
                metadata.s7_records(host, s7_data)
                if s7_data and (s7_data.get("mlfb") or s7_data.get("model") or s7_data.get("vendor")):
                    observations.active("native-s7-szl", {
                        **s7_data, "model": s7_data.get("model") or s7_data.get("model_family"),
                        "vendor": s7_data.get("vendor", "Siemens"),
                    }, inferred=("vendor",) if s7_data.get("model") else ("vendor", "model"))
                    host["vendor"] = s7_data.get("vendor", "Siemens")
                    host["fingerprint_method"] = "native_s7comm"
                    if s7_data.get("model"):
                        host["model"] = s7_data["model"]
                    elif s7_data.get("model_family"):
                        host["model"] = s7_data["model_family"]
                    if s7_data.get("firmware"):
                        host["firmware"] = s7_data["firmware"]
                    if s7_data.get("mlfb"):
                        host["mlfb"] = s7_data["mlfb"]
                        host["evidence"].append(f"Siemens MLFB: {s7_data['mlfb']}")
                    if s7_data.get("component_name"):
                        host["component_name"] = s7_data["component_name"]
                        host["evidence"].append(f"Component Name: {s7_data['component_name']}")
                    if s7_data.get("serial_number"):
                        host["serial_number"] = s7_data["serial_number"]
                        host["evidence"].append(f"Serial Number: {s7_data['serial_number']}")
                    if s7_data.get("keyswitch_mode"):
                        host["keyswitch_mode"] = s7_data["keyswitch_mode"]
                        host["evidence"].append(f"Mode selector: {s7_data['keyswitch_mode']}")
                    if s7_data.get("protection_level"):
                        host["protection_level"] = s7_data["protection_level"]
                        host["evidence"].append(f"Protection: {s7_data['protection_level']}")
                    if s7_data.get("protection_raw"):
                        host["protection_raw"] = s7_data["protection_raw"]
                    if s7_data.get("cpu_state"):
                        host["s7_cpu_state"] = s7_data["cpu_state"]
                        host["evidence"].append(f"CPU state: {s7_data['cpu_state']}")

                    host["s7_szl_status"] = dict(s7_data.get("szl_status") or {})
                    host["s7_szl_diagnostics"] = dict(s7_data.get("szl_diagnostics") or {})
                    host["s7_installed_firmware"] = s7_data.get("firmware")
                    if s7_data.get("current_protection") is not None:
                        host["s7_current_protection"] = s7_data["current_protection"]
                    for key in ("bootloader", "bootloader_source", "firmware_source",
                                "basic_hardware_order_number", "memory_card_serial_number",
                                "operating_mode_transition"):
                        if s7_data.get(key) is not None:
                            host[f"s7_{key}"] = s7_data[key]

                    host["evidence"].append("S7comm response confirmed (PLC/CPU)")
                    host.setdefault("probes", []).append({
                        "probe": "native-s7-szl",
                        "ports": "102",
                        "command": (
                            f"native s7comm SZL diagnostics {ip}:102 "
                            f"(rack {s7_data.get('rack', 0)}, slot {s7_data.get('slot', 1)}, "
                            f"{s7_data.get('requests', '?')} request(s))"
                        ),
                        "status": "data",
                        "returncode": 0,
                        "duration_s": s7_data.get("duration_s"),
                        "output": (
                            f"MLFB: {s7_data.get('mlfb')}, FW: {s7_data.get('firmware')}, "
                            f"CPU state: {s7_data.get('cpu_state')}, "
                            f"Mode selector: {s7_data.get('keyswitch_mode')}, "
                            f"Protection: {s7_data.get('protection_level')}, "
                            f"SZL: {host['s7_szl_status']}, "
                            f"SZL diagnostics: {host['s7_szl_diagnostics']}"
                        ),
                        "error": None,
                    })
                    s7_handled = True
            except Exception as e:
                if verbose:
                    _log(f"[-] {ip}: S7 native inspection failed ({e}), falling back to NSE probe")

        # 2. Fallback: Nmap s7-info NSE script
        if not s7_handled:
            try:
                output = _run_probe(
                    host, "s7-info",
                    build_probe_cmd("s7-info", ip, pacing=pacing, version_intensity=version_intensity),
                    script_timeout, verbose, ports="102",
                )

                matched_vendor = any(marker in output for marker in ("Siemens", "SIMATIC", "6ES7"))
                if matched_vendor:
                    host["vendor"] = "Siemens"
                    host["fingerprint_method"] = "nse_script"

                module = re.search(r"Module:\s*(.+)", output, re.IGNORECASE)
                if module:
                    host["model"] = module.group(1).strip()

                version = re.search(r"Version:\s*(.+)", output, re.IGNORECASE)
                if version:
                    host["firmware"] = version.group(1).strip()

                # Any s7-info response with identifiable content = PLC
                # confirmation. S7comm is PLC-only traffic by definition.
                module_type = re.search(r"Module Type:\s*(.+)", output, re.IGNORECASE)
                if module_type:
                    mtype_str = module_type.group(1).strip()
                    host["evidence"].append(
                        f"S7 Module Type: {mtype_str}"
                    )
                    if not host.get("model"):
                        host["model"] = mtype_str

                # Capture additional fields the real script provides.
                basic_hw = re.search(r"Basic Hardware:\s*(.+)", output, re.IGNORECASE)
                if basic_hw:
                    host["evidence"].append(
                        f"Basic Hardware: {basic_hw.group(1).strip()}"
                    )

                serial = re.search(r"Serial Number:\s*(.+)", output)
                if serial:
                    host["evidence"].append(
                        f"Serial Number: {serial.group(1).strip()}"
                    )

                system_name = re.search(
                    r"System Name:\s*(.+)",
                    output
                )

                if system_name:
                    host["evidence"].append(
                        f"System Name: {system_name.group(1).strip()}"
                    )

                # If we got any meaningful s7-info fields back, this is
                # definitively a PLC (S7comm is PLC-only by protocol spec).
                observations.active("s7-info", {
                    "vendor": "Siemens" if matched_vendor else None,
                    "model": host["model"] if module or module_type else None,
                    "firmware": version.group(1).strip() if version else None,
                    "serial_number": serial.group(1).strip() if serial else None,
                }, inferred=("vendor",))
                if module_type or module or host["vendor"] == "Siemens":
                    host["evidence"].append(
                        "S7comm response confirmed (PLC/CPU)"
                    )

            except Exception as e:
                if verbose:
                    _log(f"[-] {ip}: S7 fingerprint failed ({e})")

    #
    # Siemens Panel
    #
    if "HTTP" in protocols:

        try:

            output = _run_probe(
                host, "http-title",
                build_probe_cmd("http-title", ip, pacing=pacing, version_intensity=version_intensity),
                script_timeout, verbose, ports="80,443",
            )

            if "SIMATIC HMI" in output:

                observations.active("http-title", {"vendor": "Siemens"}, inferred=("vendor",))
                host["vendor"] = "Siemens"
                host["fingerprint_method"] = "nse_script"

                host["evidence"].append(
                    "SIMATIC HMI"
                )

            title = re.search(
                r"http-title:\s*(.+)",
                output
            )

            if title:
                host["evidence"].append(
                    f"Title: {title.group(1).strip()}"
                )

        except Exception as e:
            if verbose:
                _log(f"[-] {ip}: HTTP fingerprint failed ({e})")

    #
    # Rockwell EtherNet/IP
    #
    if "EtherNet/IP" in protocols:
        cip_handled = False
        if deep_inspection:
            try:
                # 1. Primary: native read-only ListIdentity (0x0063), then -
                #    only for Rockwell PLCs / communication adapters - a
                #    backplane walk via Unconnected_Send.
                cip_data = cip.query_cip_identity(ip, timeout=min(script_timeout, 1.5))
                metadata.record(host, "CIP", cip_data, "native-cip-identity")
                if cip_data and (cip_data.get("vendor") or cip_data.get("model")):
                    observations.active("native-cip-identity", cip_data)
                    host["vendor"] = cip_data.get("vendor")
                    host["fingerprint_method"] = "native_cip"
                    if cip_data.get("model"):
                        host["model"] = cip_data["model"]
                    if cip_data.get("firmware"):
                        host["firmware"] = cip_data["firmware"]
                    if cip_data.get("serial_number"):
                        host["serial_number"] = cip_data["serial_number"]
                        host["evidence"].append(f"Serial Number: {cip_data['serial_number']}")
                    if cip_data.get("device_type"):
                        host["evidence"].append(f"Device Type: {cip_data['device_type']}")
                    if cip_data.get("keyswitch"):
                        host["rockwell_keyswitch"] = cip_data["keyswitch"]
                        host["evidence"].append(f"Keyswitch: {cip_data['keyswitch']}")
                    if cip_data.get("device_state"):
                        host["cip_device_state"] = cip_data["device_state"]
                        host["evidence"].append(f"CIP device state: {cip_data['device_state']}")

                    # Backplane chassis walk (Rockwell PLC / comms adapter only)
                    chassis = []
                    walk = None
                    if cip.should_walk_backplane(cip_data):
                        walk = cip.walk_backplane(
                            ip,
                            timeout=min(script_timeout, 1.5),
                            delay_s=_pacing_delay_s(pacing),
                        )
                        chassis = walk.get("modules") or []

                    for outcome in (walk or {}).get("slot_status", {}).values():
                        if outcome == "no reply":
                            metadata.note(host, "CIP", "absent")
                        elif "malformed" in outcome:
                            metadata.note(host, "CIP", "incomplete")
                        elif outcome != "module":
                            metadata.note(host, "CIP", "unsupported")
                    if chassis:
                        host["chassis_modules"] = chassis
                        for m in chassis:
                            metadata.record(host, "CIP", m, "native-cip-backplane", slot=m["slot"])
                            host["evidence"].append(
                                f"Chassis Slot {m['slot']}: {m['model']} ({m['device_type']}) FW {m.get('firmware', 'N/A')}"
                            )
                            if "Programmable Logic Controller" in m.get("device_type", "") and not host.get("controller_cpu"):
                                host["controller_cpu"] = m

                    requests = (cip_data.get("requests") or 1) + (walk.get("requests", 0) if walk else 0)
                    duration = (cip_data.get("duration_s") or 0.0) + (walk.get("duration_s", 0.0) if walk else 0.0)
                    last_slot = cip.DEFAULT_MAX_SLOTS - 1

                    if walk is None:
                        walk_note = "skipped (not a Rockwell PLC / communications adapter)"
                        command = f"native EtherNet/IP ListIdentity {ip}:44818 ({requests} request(s))"
                    else:
                        walk_note = f"{len(chassis)} module(s) in slots 0-{last_slot}"
                        command = (
                            f"native EtherNet/IP ListIdentity + backplane walk "
                            f"(Unconnected_Send, slots 0-{last_slot}) {ip}:44818 ({requests} request(s))"
                        )

                    host.setdefault("probes", []).append({
                        "probe": "native-cip-identity",
                        "ports": "44818",
                        "command": command,
                        "status": "data",
                        "returncode": 0,
                        "duration_s": round(duration, 3),
                        "output": (
                            f"Vendor: {host.get('vendor')}, Model: {host.get('model')}, "
                            f"FW: {host.get('firmware')}, Keyswitch: {cip_data.get('keyswitch')}, "
                            f"Device state: {cip_data.get('device_state')}, Backplane walk: {walk_note}"
                        ),
                        "error": None,
                    })
                    cip_handled = True
            except Exception as e:
                if verbose:
                    _log(f"[-] {ip}: CIP native inspection failed ({e}), falling back to NSE probe")

        # 2. Fallback: Nmap enip-info NSE script
        if not cip_handled:
            try:
                output = _run_probe(
                    host, "enip-info",
                    build_probe_cmd("enip-info", ip, pacing=pacing),
                    script_timeout, verbose, ports="44818",
                )

                vendor = re.search(
                    r"vendor:\s*(.+)",
                    output,
                    re.IGNORECASE,
                )

                if vendor:
                    host["vendor"] = vendor.group(1).strip()
                    host["fingerprint_method"] = "nse_script"

                product = re.search(
                    r"(?:productName|product\s*name):\s*(.+)",
                    output,
                    re.IGNORECASE,
                )

                if product:
                    host["model"] = product.group(1).strip()

                revision = re.search(
                    r"revision:\s*(.+)",
                    output,
                    re.IGNORECASE,
                )

                if revision:
                    host["firmware"] = revision.group(1).strip()

                device_type = re.search(
                    r"(?:device\s*type|type):\s*(.+)",
                    output,
                    re.IGNORECASE,
                )

                observations.active("enip-info", {
                    "vendor": vendor.group(1).strip() if vendor else None,
                    "model": product.group(1).strip() if product else None,
                    "firmware": revision.group(1).strip() if revision else None,
                    "device_type": device_type.group(1).strip() if device_type else None,
                })
                if device_type:

                    host["evidence"].append(
                        f"Device Type: {device_type.group(1).strip()}"
                    )

            except Exception as e:
                if verbose:
                    _log(f"[-] {ip}: EtherNet/IP fingerprint failed ({e})")

    #
    # Modbus TCP (Native Read Device Identification FC 43 / MEI 14)
    #
    if "Modbus" in protocols and deep_inspection:
        try:
            started = time.monotonic()
            mb_data = modbus.query_modbus_device_id(ip, timeout=min(script_timeout, 1.5))
            elapsed = time.monotonic() - started
            reported = mb_data if mb_data is not None else {}
            if reported.get("model_from_product_name"):
                reported = {k: v for k, v in reported.items() if k != "model"}
            metadata.record(host, "Modbus", reported, "native-modbus-mei")
            if mb_data and (mb_data.get("vendor") or mb_data.get("product_code") or mb_data.get("model")):
                observations.active("native-modbus-mei", {
                    **mb_data, "model": mb_data.get("product_code") or mb_data.get("model"),
                })
                if not host.get("vendor") and mb_data.get("vendor"):
                    host["vendor"] = mb_data["vendor"]
                if not host.get("model") and (mb_data.get("product_code") or mb_data.get("model")):
                    host["model"] = mb_data.get("product_code") or mb_data.get("model")
                if not host.get("firmware") and mb_data.get("firmware"):
                    host["firmware"] = mb_data["firmware"]
                if host.get("fingerprint_method") in ("none", "port_signature"):
                    host["fingerprint_method"] = "native_modbus"

                if mb_data.get("vendor"):
                    host["evidence"].append(f"Modbus Vendor: {mb_data['vendor']}")
                if mb_data.get("product_code"):
                    host["evidence"].append(f"Modbus Product: {mb_data['product_code']}")
                if mb_data.get("firmware"):
                    host["evidence"].append(f"Modbus Revision: {mb_data['firmware']}")

                host.setdefault("probes", []).append({
                    "probe": "native-modbus-mei",
                    "ports": "502",
                    "command": f"native Modbus FC43/14 Read Device Identification {ip}:502",
                    "status": "data",
                    "returncode": 0,
                    "duration_s": round(elapsed, 3),
                    "output": f"Vendor: {mb_data.get('vendor')}, Product: {mb_data.get('product_code')}, Rev: {mb_data.get('firmware')}",
                    "error": None,
                })
        except Exception as e:
            if verbose:
                _log(f"[-] {ip}: Modbus native inspection failed ({e})")

    #
    # B&R Automation
    #
    # Migrated from ad-hoc Python requests-based HTTP probing to a proper
    # custom Nmap NSE script (data/nse/br-info.nse), for architectural
    # consistency with Siemens (s7-info) and Rockwell (enip-info).
    #
    # The NSE script probes SDM/mapp View/mapp Cockpit web endpoints.
    # Raw PVI/ANSL/SafeDESIGNER ports are still handled via port-signature
    # evidence only (no public protocol spec exists).
    #
        # B&R web components (SDM / mapp View / mapp Cockpit) are confirmed by the
    # br-info NSE script. Raw engineering ports have no public protocol spec
    # and are recorded by port number only (see core/vendors.py):
    #   - PVI/ANSL (11159, 11160, 11169) mark the vendor as "unconfirmed" B&R;
    #   - 50000/51000/8084/81 are shared with other products: evidence only.
    br_ports = {p["port"] for p in host.get("ot_ports", []) if p.get("state", "open") == "open"}
    br_http_ports = br_ports & vendors.BR_HTTP_PORTS

    if br_ports & (vendors.BR_DISTINCTIVE_PORTS | vendors.BR_SHARED_PORTS) or "HTTP" in protocols:

        br_confirmed = False

        if br_http_ports or "HTTP" in protocols:

            scan_ports = ",".join(str(p) for p in sorted(
                br_http_ports | ({80} if "HTTP" in protocols else set())
            ))

            try:
                output = _run_probe(
                    host, "br-info",
                    build_probe_cmd("br-info", ip, ports=scan_ports, pacing=pacing),
                    script_timeout, verbose, ports=scan_ports,
                )

                if "Vendor: B&R" in output:
                    observations.active("br-info", {"vendor": vendors.BR_CONFIRMED})
                    host["vendor"] = vendors.BR_CONFIRMED
                    host["fingerprint_method"] = "nse_script"
                    br_confirmed = True

                # One line per component actually matched in the page body.
                components = [c.strip() for c in re.findall(r"Component:\s*(.+)", output, re.IGNORECASE)]
                if components:
                    if "Vendor: B&R" not in output:
                        observations.active("br-info", {"vendor": vendors.BR_CONFIRMED}, inferred=("vendor",))
                    host["evidence"].extend(components)
                    host["fingerprint_method"] = "nse_script"
                    br_confirmed = True
                    if not host.get("vendor"):
                        host["vendor"] = vendors.BR_CONFIRMED

                title = re.search(r"Title\s*\([^)]*\):\s*(.+)", output)
                if title:
                    host["evidence"].append(f"BR-Info Title: {title.group(1).strip()}")

            except Exception as e:
                if verbose:
                    _log(f"[-] {ip}: B&R NSE probe failed ({e})")

        port_signatures = {
            11169: "B&R Automation Studio/ANSL port open (11169)",
            11159: "B&R PVI legacy port open (11159)",
            11160: "B&R PVI fast-transfer port open (11160)",
            50000: "Port 50000 open (B&R SafeDESIGNER uses it; also common on other products)",
            51000: "Port 51000 open (B&R SafeDESIGNER secondary; also used by other products)",
            8084: "Port 8084 open (B&R mapp Cockpit default; also used by other products)",
        }
        for port_num, desc in port_signatures.items():
            if port_num in br_ports:
                host["evidence"].append(desc)

        if (not br_confirmed and host.get("vendor") is None
                and br_ports & vendors.BR_DISTINCTIVE_PORTS):
            observations.active("port_signature", {"vendor": vendors.BR_UNCONFIRMED}, inferred=("vendor",))
            host["vendor"] = vendors.BR_UNCONFIRMED
            host["fingerprint_method"] = "port_signature"

    observations.attach(host)
    return host


def fingerprint(data, verbose=False, workers=DEFAULT_WORKERS, script_timeout=30,
                pacing=None, version_intensity=None, deep_inspection=False):

    if not data:
        return data

    total = len(data)
    mode_msg = " (Deep OT Protocol Inspection enabled)" if deep_inspection else ""
    print(f"[+] Fingerprinting {total} asset(s) with {min(workers, total)} worker(s){mode_msg}...")

    done = 0

    # Submit all hosts to the pool and update each host dict in place as
    # results land - order of completion doesn't matter since each host is
    # independent and `data` holds references, not copies.
    with ThreadPoolExecutor(max_workers=max(1, workers)) as executor:

        future_to_host = {
            executor.submit(_fingerprint_host, host, verbose, script_timeout,
                            pacing=pacing, version_intensity=version_intensity,
                            deep_inspection=deep_inspection): host
            for host in data
        }

        for future in as_completed(future_to_host):
            host = future_to_host[future]

            try:
                future.result()
            except Exception as e:
                if verbose:
                    _log(f"[-] {host.get('ip', '?')}: fingerprinting crashed ({e})")

            done += 1
            _log(f"[+] Fingerprinted {done}/{total} ({host.get('ip', '?')})")

    return data
