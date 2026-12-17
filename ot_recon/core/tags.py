# ot_recon/core/tags.py
#
# Read-only controller data collection for the `ot-recon tags` command.
#
# Rockwell: uses the optional pycomm3 LogixDriver to read controller identity,
# keyswitch, tag definitions, data types and (when requested) tag values.
# Siemens: uses the native classic S7 client for identity, block inventory and
# raw reads from non-optimized DBs.
#
# This module never calls write methods, clock setters, STOP/RUN requests or
# block downloads.

import csv
import io
import json
import math
import time
from datetime import datetime


class TagsError(Exception):
    """A read-only tag collection could not run."""


def _json_safe(value):
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            return str(value)
        return value
    if isinstance(value, (bytes, bytearray)):
        return {"hex": bytes(value).hex()}
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(v) for v in value]
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def _load_logix_driver():
    try:
        from pycomm3 import LogixDriver
    except ImportError as e:
        raise TagsError(
            "pycomm3 is not installed. Install the optional tags dependency: "
            "python -m pip install -e \".[tags]\""
        ) from e
    return LogixDriver


def _safe_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _rockwell_controller_info(info):
    if not isinstance(info, dict):
        return {}
    revision = info.get("revision")
    if isinstance(revision, dict):
        fw = f"{revision.get('major', '?')}.{revision.get('minor', 0):02d}"
    elif isinstance(revision, (list, tuple)) and len(revision) >= 2:
        fw = f"{revision[0]}.{int(revision[1]):02d}"
    else:
        fw = info.get("firmware")
    return _json_safe({
        "vendor": info.get("vendor"),
        "product_type": info.get("product_type"),
        "product_code": info.get("product_code"),
        "product_name": info.get("product_name"),
        "model": info.get("product_name"),
        "revision": revision,
        "firmware": fw,
        "serial": info.get("serial") or info.get("serial_number"),
        "keyswitch": info.get("keyswitch"),
        "program_name": info.get("name"),
    })


def _rockwell_tag_summary(tag):
    data_type = tag.get("data_type")
    if isinstance(data_type, dict):
        dt_name = data_type.get("name") or tag.get("data_type_name")
        attrs = data_type.get("attributes") or []
    else:
        dt_name = tag.get("data_type_name") or data_type
        attrs = []
    dims = tag.get("dimensions") or []
    dim = tag.get("dim") or 0
    return _json_safe({
        "tag_name": tag.get("tag_name"),
        "data_type_name": dt_name,
        "tag_type": tag.get("tag_type"),
        "dim": dim,
        "dimensions": dims[:dim] if dim else [],
        "string": tag.get("string"),
        "external_access": tag.get("external_access"),
        "alias": tag.get("alias"),
        "instance_id": tag.get("instance_id"),
        "attributes": attrs,
    })


def _rockwell_data_types(data_types):
    out = []
    if not isinstance(data_types, dict):
        return out
    for name, definition in data_types.items():
        if not isinstance(definition, dict):
            out.append({"name": str(name)})
            continue
        members = []
        internal = definition.get("internal_tags") or {}
        if isinstance(internal, dict):
            for member, info in internal.items():
                if not isinstance(info, dict):
                    continue
                members.append({
                    "name": member,
                    "data_type_name": info.get("data_type_name"),
                    "tag_type": info.get("tag_type"),
                    "offset": info.get("offset"),
                    "bit": info.get("bit"),
                    "array": info.get("array"),
                    "string": info.get("string"),
                })
        out.append({
            "name": definition.get("name") or str(name),
            "attributes": definition.get("attributes") or [],
            "members": members,
            "string": definition.get("string"),
        })
    return _json_safe(out)


def _rockwell_read_spec(tag, max_array_elements):
    name = tag.get("tag_name")
    dim = tag.get("dim") or 0
    if not dim:
        return name, False
    dims = tag.get("dimensions") or []
    total = 1
    for d in dims[:dim]:
        total *= max(1, _safe_int(d, 1))
    if total <= 1:
        return name, False
    if total > max_array_elements:
        return f"{name}{{{max_array_elements}}}", True
    return f"{name}{{{total}}}", False


def detect_vendor(ip, timeout=3.0):
    """Detect Siemens S7 or Rockwell EtherNet/IP identity with read-only probes."""
    from ot_recon.core.protocols import s7, cip

    info = s7.query_s7_info(ip, timeout=timeout)
    if info:
        return "siemens", info
    cid = cip.query_cip_identity(ip, timeout=timeout)
    if cid:
        return "rockwell", cid
    return None, {}


def read_rockwell(ip, port=44818, slot=None, program="*", values=False,
                  timeout=5.0, max_value_tags=200,
                  max_array_elements=64):
    """Read Rockwell Logix identity, tag metadata and optional values."""
    LogixDriver = _load_logix_driver()
    path = f"{ip}/{slot}" if slot is not None else ip
    scope = None if str(program).lower() in ("", "controller") else program
    warnings = []
    if port != 44818:
        warnings.append(
            f"Rockwell port override {port} is not supported by pycomm3; using 44818."
        )
    started = time.monotonic()

    try:
        with LogixDriver(path, init_tags=False, init_program_tags=False,
                         timeout=timeout) as plc:
            info = dict(plc.info or {})
            if "name" not in info:
                try:
                    info["name"] = plc.get_plc_name()
                except Exception:
                    pass
            tag_list = plc.get_tag_list(program=scope, cache=True) or []
            tags = [_rockwell_tag_summary(t) for t in tag_list]
            data_types = _rockwell_data_types(getattr(plc, "data_types", {}))
            values_out = []
            if values:
                candidates = [t for t in tag_list
                              if str(t.get("external_access") or "") != "None"][:max_value_tags]
                if len(tag_list) > len(candidates):
                    warnings.append(
                        f"Value reads were capped at {len(candidates)} tag(s) out of {len(tag_list)}."
                    )
                specs = []
                truncated_tags = set()
                for tag in candidates:
                    spec, truncated = _rockwell_read_spec(tag, max_array_elements)
                    specs.append((tag, spec))
                    if truncated:
                        truncated_tags.add(tag.get("tag_name"))
                if truncated_tags:
                    warnings.append(
                        f"{len(truncated_tags)} array tag(s) were read up to "
                        f"{max_array_elements} elements."
                    )
                for start in range(0, len(specs), 50):
                    chunk = specs[start:start + 50]
                    try:
                        results = plc.read(*[spec for _, spec in chunk])
                    except Exception as e:
                        for tag, spec in chunk:
                            values_out.append({"tag_name": tag.get("tag_name"),
                                               "read_spec": spec, "value": None,
                                               "type": None, "error": str(e)})
                        continue
                    if not isinstance(results, list):
                        results = [results]
                    by_spec = {spec: result for (_, spec), result in zip(chunk, results)}
                    for tag, spec in chunk:
                        result = by_spec.get(spec)
                        if result is None:
                            values_out.append({"tag_name": tag.get("tag_name"),
                                               "read_spec": spec, "value": None,
                                               "type": None, "error": "no result"})
                            continue
                        values_out.append({
                            "tag_name": tag.get("tag_name"),
                            "read_spec": spec,
                            "value": _json_safe(getattr(result, "value", None)),
                            "type": getattr(result, "type", None),
                            "error": (_json_safe(getattr(result, "error", None))
                                      if getattr(result, "error", None) else None),
                        })
    except TagsError:
        raise
    except Exception as e:
        raise TagsError(f"Rockwell read failed: {e}") from e

    controller = _rockwell_controller_info(info)
    program_count = sum(1 for t in tags if str(t.get("tag_name") or "").startswith("Program:"))
    return {
        "vendor": "rockwell",
        "target": ip,
        "port": port,
        "path": path,
        "collected_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "duration_s": round(time.monotonic() - started, 3),
        "controller": controller,
        "tags": tags,
        "data_types": data_types,
        "values_requested": bool(values),
        "values": values_out,
        "summary": {
            "tag_count": len(tags),
            "controller_scope_tags": len(tags) - program_count,
            "program_scope_tags": program_count,
            "data_type_count": len(data_types),
            "values_read": len(values_out),
            "keyswitch": controller.get("keyswitch"),
            "program_name": controller.get("program_name"),
        },
        "warnings": warnings,
    }


def parse_db_spec(text):
    """Parse DB:START:LENGTH into a validated tuple."""
    parts = str(text).strip().split(":")
    if len(parts) != 3:
        raise ValueError(f"invalid DB read {text!r}; use DB:START:LENGTH, e.g. 1:0:16")
    try:
        db, start, length = (int(p, 0) for p in parts)
    except ValueError:
        raise ValueError(f"invalid DB read {text!r}; DB, START and LENGTH must be integers")
    if not 1 <= db <= 65535:
        raise ValueError("DB number must be 1..65535")
    if start < 0 or length < 1 or length > 4096:
        raise ValueError("START must be >= 0 and LENGTH must be 1..4096")
    return db, start, length


def read_siemens(ip, port=102, timeout=3.0, db_reads=(), include_blocks=True):
    """Read Siemens identity, block inventory and optional raw DB bytes."""
    from ot_recon.core.protocols import s7

    started = time.monotonic()
    info = s7.query_s7_info(ip, port=port, timeout=timeout)
    if not info:
        raise TagsError(f"No readable S7 reply from {ip}:{port}")

    warnings = []
    rack = info.get("rack", 0)
    slot = info.get("slot", 1)
    blocks = None
    if include_blocks:
        blocks = s7.list_blocks(ip, port=port, timeout=timeout, rack=rack, slot=slot)
        if blocks.get("status") != "ok":
            detail = (blocks.get("message") or blocks.get("userdata_error")
                      or blocks.get("return_code") or blocks.get("status"))
            warnings.append(f"Block inventory was unavailable ({detail}).")

    db_results = []
    for db, start, length in db_reads:
        result = s7.probe_read_db(ip, db, start, length, port=port,
                                  timeout=timeout, rack=rack, slot=slot)
        db_results.append(result)
        if result.get("status") != "ok":
            warnings.append(
                f"DB{db} read at {start} length {length} failed ({result.get('status')})."
            )

    if info.get("model_family") in ("S7-1200", "S7-1500"):
        warnings.append(
            "Classic S7 has no symbolic tag name service. Block inventory and raw "
            "DB reads need PUT/GET enabled. Optimized DBs refuse byte-offset reads."
        )

    counts = (blocks or {}).get("counts") or {}
    return {
        "vendor": "siemens",
        "target": ip,
        "port": port,
        "collected_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "duration_s": round(time.monotonic() - started, 3),
        "controller": _json_safe(info),
        "blocks": blocks,
        "db_reads": db_results,
        "summary": {
            "model": info.get("model") or info.get("model_family"),
            "firmware": info.get("firmware"),
            "cpu_state": info.get("cpu_state"),
            "keyswitch_mode": info.get("keyswitch_mode"),
            "protection_level": info.get("protection_level"),
            "block_counts": counts,
            "db_reads_requested": len(db_reads),
            "db_reads_ok": sum(1 for r in db_results if r.get("status") == "ok"),
        },
        "warnings": warnings,
    }


def result_to_csv(result):
    """Flatten a Rockwell or Siemens result into CSV rows."""
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    if result.get("vendor") == "rockwell":
        writer.writerow(["kind", "tag_name", "data_type", "tag_type", "dimensions",
                         "external_access", "alias", "value", "error"])
        values = {v.get("tag_name"): v for v in result.get("values") or []}
        for tag in result.get("tags") or []:
            name = tag.get("tag_name")
            value = values.get(name) or {}
            dims = "x".join(str(d) for d in (tag.get("dimensions") or []))
            writer.writerow([
                "tag", name, tag.get("data_type_name"), tag.get("tag_type"), dims,
                tag.get("external_access"), tag.get("alias"),
                json.dumps(value.get("value"), ensure_ascii=False) if value else "",
                value.get("error") or "",
            ])
        return out.getvalue()

    writer.writerow(["kind", "name", "count", "numbers", "db", "start", "length",
                     "bytes_read", "status", "data_hex"])
    blocks = result.get("blocks") or {}
    for name, count in (blocks.get("counts") or {}).items():
        numbers = (blocks.get("blocks") or {}).get(name) or []
        writer.writerow(["block", name, count, " ".join(str(n) for n in numbers),
                         "", "", "", "", blocks.get("status"), ""])
    for item in result.get("db_reads") or []:
        writer.writerow(["db_read", f"DB{item.get('db')}", "", "",
                         item.get("db"), item.get("start"), item.get("length"),
                         item.get("bytes_read"), item.get("status"),
                         item.get("data_hex")])
    return out.getvalue()


def format_result(result):
    """Return brief human-readable lines for a tags result."""
    lines = []
    c = result.get("controller") or {}
    if result.get("vendor") == "rockwell":
        lines.append(
            f"Target {result['target']}: {c.get('vendor') or 'Rockwell'} "
            f"{c.get('model') or '-'} FW {c.get('firmware') or '-'}"
        )
        lines.append(
            f"Keyswitch: {c.get('keyswitch') or 'Unknown'} | "
            f"Program: {c.get('program_name') or '-'}"
        )
        s = result.get("summary") or {}
        lines.append(
            f"Tags: {s.get('tag_count', 0)} "
            f"({s.get('controller_scope_tags', 0)} controller, "
            f"{s.get('program_scope_tags', 0)} program) | "
            f"Data types: {s.get('data_type_count', 0)}"
        )
        for tag in result.get("tags") or []:
            dims = tag.get("dimensions") or []
            dim_text = "[" + ",".join(str(d) for d in dims) + "]" if dims else ""
            lines.append(
                f"  {tag.get('tag_name')} : {tag.get('data_type_name') or '?'}"
                f"{dim_text} ({tag.get('tag_type') or '?'}, "
                f"access {tag.get('external_access') or '?'})"
            )
        if result.get("values_requested"):
            ok = sum(1 for v in result.get("values") or [] if not v.get("error"))
            lines.append(f"Values read: {ok}/{len(result.get('values') or [])}")
            for item in result.get("values") or []:
                if item.get("error"):
                    lines.append(f"  {item.get('tag_name')}: ERROR {item.get('error')}")
                else:
                    lines.append(f"  {item.get('tag_name')} = {item.get('value')!r}")
    else:
        lines.append(
            f"Target {result['target']}: Siemens {c.get('model') or c.get('model_family') or '-'} "
            f"FW {c.get('firmware') or '-'}"
        )
        lines.append(
            f"CPU state: {c.get('cpu_state') or 'Unknown'} | "
            f"Selector: {c.get('keyswitch_mode') or 'Not present/assessed'} | "
            f"Protection: {c.get('protection_level') or 'Unknown'}"
        )
        blocks = result.get("blocks") or {}
        if blocks:
            lines.append(f"Block inventory: {blocks.get('status')}")
            for name, count in (blocks.get("counts") or {}).items():
                nums = (blocks.get("blocks") or {}).get(name) or []
                sample = ", ".join(str(n) for n in nums[:20])
                more = " ..." if len(nums) > 20 else ""
                lines.append(f"  {name}: {count} block(s) {sample}{more}")
        for item in result.get("db_reads") or []:
            lines.append(
                f"  DB{item.get('db')} @ {item.get('start')} len {item.get('length')}: "
                f"{item.get('status')} ({item.get('bytes_read')} byte(s))"
            )
            if item.get("data_hex"):
                lines.append(f"    hex: {item.get('data_hex')}")

    for warning in result.get("warnings") or []:
        lines.append(f"Warning: {warning}")
    return "\n".join(lines)
