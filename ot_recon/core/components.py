"""Project retained evidence into host-local components, without changing host identity."""
import re

from ot_recon.core import vendors
from ot_recon.core.identity import normalized

FIELDS = ("name", "vendor", "model", "serial_number", "hardware_revision", "firmware",
          "version", "build", "device_type", "order_number")
KINDS = ("hardware", "cpu", "module", "runtime", "software", "bootloader", "service")
BR_SERVICES = {"System Diagnostics Manager (SDM)": "sdm", "mapp View": "mapp-view",
               "mapp Cockpit": "mapp-cockpit"}
MAX_OBSERVATIONS = 256


def _text(value):
    if type(value) not in (str, int):
        return None
    value = str(value).strip()
    return value if value.isprintable() and len(value) <= 256 and normalized("", value) else None


def _mapping(value):
    return value if isinstance(value, dict) else {}


def _rows(value):
    return value if isinstance(value, list) else []


def _observations(host):
    """Only map explicit fields. Page titles and ports are not version evidence."""
    # Keep legacy endpoint fields distinct from CPU or slot-specific evidence.
    status = vendors.br_status(host)
    if status != "unconfirmed":
        identity = _mapping(host.get("identity_evidence"))
        for field in ("model", "serial_number", "firmware"):
            if status == "confirmed" and field == "firmware":
                continue
            for row in _rows(identity.get(field)):
                if _mapping(row).get("kind") == "observed":
                    yield "hardware", "endpoint", row.get("source"), {field: row.get("value")}
    if status == "confirmed":
        br = _mapping(host.get("br"))
        for line in _rows(host.get("evidence")):
            if not isinstance(line, str):
                continue
            label = re.sub(r" (?:confirmed )?on port [0-9]{1,5}$", "", line.strip())
            if label in BR_SERVICES:
                yield "service", "br." + BR_SERVICES[label], "br-info", {"name": label}
        runtime = _mapping(br.get("automation_runtime"))
        if runtime.get("version") or runtime.get("build"):
            yield "runtime", "br.ar", "br.automation_runtime", {
                "name": "Automation Runtime", "version": runtime.get("version"), "build": runtime.get("build")}
        cpu = _mapping(br.get("cpu"))
        if cpu:
            yield "cpu", "cpu", "br.cpu", cpu
        if br.get("cpu_firmware") or br.get("hardware_revision"):
            yield "cpu", "cpu", "br", {"firmware": br.get("cpu_firmware"),
                                       "hardware_revision": br.get("hardware_revision")}

    if host.get("s7_installed_firmware") or host.get("s7_basic_hardware_order_number"):
        yield "cpu", "cpu", "s7", {"firmware": host.get("s7_installed_firmware"),
                                    "order_number": host.get("s7_basic_hardware_order_number")}
    if host.get("s7_bootloader"):
        yield "bootloader", "cpu.bootloader", "s7_bootloader", {"version": host["s7_bootloader"]}

    for module in _rows(host.get("chassis_modules")):
        slot = _mapping(module).get("slot")
        if type(slot) is int and 0 <= slot <= 255:
            yield "module", f"slot.{slot}", "chassis_modules", module

    # Adapters can supply additional typed observations without a new CLI option.
    for row in _rows(host.get("component_observations")):
        if isinstance(row, dict):
            yield row.get("kind"), row.get("id"), row.get("source"), _mapping(row.get("fields"))


def project(host):
    """A missing attribute remains unknown. Conflicts have no selected winner."""
    groups = {}
    truncated = False
    for index, (kind, key, source, values) in enumerate(_observations(host)):
        if index >= MAX_OBSERVATIONS:
            truncated = True
            break
        if (kind not in KINDS or not isinstance(key, str)
                or not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,63}", key) or not _text(source)):
            continue
        fields = {k: value for k in FIELDS if (value := _text(values.get(k))) is not None}
        if fields:
            groups.setdefault((kind, key), set()).add((_text(source), tuple(fields.items())))

    items = []
    for (kind, key), records in sorted(groups.items()):
        sources = [{"source": source, "fields": dict(fields)} for source, fields in sorted(records)]
        fields, conflicts = {}, {}
        for field in FIELDS:
            values = sorted({row["fields"][field] for row in sources if field in row["fields"]})
            if len(values) == 1:
                fields[field] = values[0]
            elif values:
                conflicts[field] = values
        items.append(dict(kind=kind, id=key, fields=fields, conflicts=conflicts, sources=sources))
    missing = []
    if vendors.br_status(host) == "confirmed":
        selected = {(item["kind"], item["id"]): item["fields"] for item in items}
        for kind, key, field, label in (("cpu", "cpu", "model", "CPU model"),
                                        ("cpu", "cpu", "firmware", "CPU firmware"),
                                        ("runtime", "br.ar", "version", "Automation Runtime version")):
            if field not in selected.get((kind, key), {}):
                missing.append(label)
    if items or missing or truncated:
        return {"version": 1, "items": items, "unresolved": missing, "truncated": truncated}


def _valid_item(item):
    def valid_fields(values):
        return isinstance(values, dict) and all(k in FIELDS and isinstance(v, str) and _text(v)
                                                for k, v in values.items())

    return (set(item) == {"id", "kind", "fields", "conflicts", "sources"}
            and item["kind"] in KINDS and re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,63}", item["id"])
            and valid_fields(item["fields"]) and isinstance(item["conflicts"], dict)
            and all(k in FIELDS and isinstance(v, list) and 1 < len(v) <= MAX_OBSERVATIONS
                    and all(isinstance(s, str) and _text(s) for s in v) for k, v in item["conflicts"].items())
            and isinstance(item["sources"], list) and 0 < len(item["sources"]) <= MAX_OBSERVATIONS
            and all(set(row) == {"source", "fields"} and isinstance(row["source"], str)
                    and _text(row["source"]) and valid_fields(row["fields"]) for row in item["sources"]))


def inventory(host):
    """Use the recorded projection when available, derive one for historical files."""
    saved = _mapping(host.get("component_inventory"))
    if saved.get("version") == 1 and isinstance(saved.get("items"), list):
        try:
            # A damaged optional extension must not break historical reports.
            if (set(saved) == {"version", "items", "unresolved", "truncated"}
                    and len(saved["items"]) <= MAX_OBSERVATIONS
                    and type(saved["truncated"]) is bool and isinstance(saved["unresolved"], list)
                    and len(saved["unresolved"]) <= MAX_OBSERVATIONS
                    and all(isinstance(v, str) and _text(v) for v in saved["unresolved"])
                    and all(_valid_item(item) for item in saved["items"])):
                return saved
        except (KeyError, TypeError, AttributeError):
            pass
    return project(host)


def view(host):
    result = inventory(host)
    if result:
        return dict(host, component_inventory=result)
    if "component_inventory" in host:
        return {k: v for k, v in host.items() if k != "component_inventory"}
    return host


def describe(item):
    values = ", ".join(f"{k}: {v}" for k, v in item["fields"].items())
    conflicts = ", ".join(item["conflicts"])
    return (item["kind"], item["id"], values or "-", conflicts or "-",
            ", ".join(sorted({row["source"] for row in item["sources"]})))


def changes(before, after):
    """Compare only linked subjects with two unambiguous observations."""
    def index(host):
        data = host.get("component_inventory") or {}
        if data.get("truncated"):
            return {}
        return {(item["kind"], item["id"]): item for item in data.get("items", [])}

    old, new = index(before), index(after)
    for subject in sorted(old.keys() & new.keys()):
        a, b = old[subject], new[subject]
        # Legacy endpoint transitions are already handled in lifecycle.transitions.
        if subject == ("hardware", "endpoint") or a["conflicts"] or b["conflicts"]:
            continue
        left, right = a["fields"], b["fields"]
        for field in FIELDS:
            if field in left and field in right and left[field] != right[field]:
                yield {"kind": "component_changed", "component_kind": subject[0], "component": subject[1],
                       "field": field, "before": left[field], "after": right[field]}
