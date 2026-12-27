"""Strict validation for web-managed YAML. The legacy CLI loader stays permissive."""

import ipaddress
import math
import os
import re
from datetime import datetime, timezone

import yaml

from ot_recon.core import assurance, config, profiles

MAX_BYTES = 128 * 1024
EDITABLE = {
    "scope": {"allowed", "exclude", "max_addresses"},
    "output": {"format", "keep_snapshots", "outfile"},
    "cve": {"live_lookup", "request_timeout", "cache_ttl_days"},
    "zones": None, "conduits": None, "segmentation_exceptions": None,
}


class DraftError(ValueError):
    """Safe to show without echoing user data."""


_ALLOWED_TAGS = {"tag:yaml.org,2002:" + t for t in ("str", "map", "seq", "int", "bool", "null", "float")}


class StrictLoader(yaml.SafeLoader):
    depth = 0

    def compose_node(self, parent, index):
        if self.depth >= 24 or self.check_event(yaml.AliasEvent):
            raise DraftError("YAML aliases and nesting beyond 24 levels are unsupported.")
        self.depth += 1
        node = super().compose_node(parent, index)
        self.depth -= 1
        if node.tag not in _ALLOWED_TAGS:
            raise DraftError(f"Unsupported YAML type at line {node.start_mark.line + 1}. Quote timestamps.")
        return node

    def construct_mapping(self, node, deep=False):
        result = {}
        for key, value in node.value:
            if key.tag != "tag:yaml.org,2002:str" or not key.value.strip():
                raise DraftError(f"Expected a text key at line {key.start_mark.line + 1}.")
            if key.value in result:
                raise DraftError(f"Duplicate key at line {key.start_mark.line + 1}.")
            result[key.value] = self.construct_object(value, deep=deep)
        return result


def parse(text):
    if not isinstance(text, str) or len(text.encode("utf-8")) > MAX_BYTES:
        raise ValueError("Provide UTF-8 YAML up to 128 KiB.")
    try:
        value = yaml.load(text, Loader=StrictLoader)
    except DraftError:
        raise
    except (ValueError, OverflowError, RecursionError):
        raise ValueError("Invalid YAML value.") from None
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        raise ValueError("Invalid YAML" + where + ".") from None
    if not isinstance(value, dict):
        raise ValueError("Expected a YAML mapping. Use {} to inherit everything.")
    return value


def _networks(items, field):
    if isinstance(items, str):
        items = [v.strip() for v in items.split(",")]
    if not isinstance(items, list) or not all(isinstance(item, str) for item in items):
        raise ValueError(f"{field} requires a list of networks.")
    try:
        return [ipaddress.IPv4Network(item, strict=True) for item in items]
    except ValueError:
        raise ValueError(f"{field} requires IPv4 addresses or aligned CIDRs.") from None


def _validate_policy(cfg):
    zones = cfg.get("zones", {})
    conduits = cfg.get("conduits", [])
    if not isinstance(zones, dict) or not isinstance(conduits, list):
        raise ValueError("Use a zones mapping and a conduits list.")
    for networks in zones.values():
        if isinstance(networks, str):
            networks = [networks]
        if not _networks(networks, "zones"):
            raise ValueError("Every zone needs at least one network.")
    for row in conduits:
        if (not isinstance(row, dict) or set(row) != {"from", "to", "ports"}
                or any(not isinstance(row[k], str) or row[k] not in zones for k in ("from", "to"))):
            raise ValueError("Conduits require known from and to zones and a ports list.")
        if not isinstance(row["ports"], list) or any(type(p) is not int or not 1 <= p <= 65535
                                                     for p in row["ports"]):
            raise ValueError("Conduit ports must be integers from 1 to 65535.")
    assurance.exceptions(cfg, datetime.now(timezone.utc).isoformat(), set())
    for row in cfg.get("segmentation_exceptions", []):
        if set(row) != {"finding_id", "ticket", "approved_by", "start", "end"}:
            raise ValueError("Unknown segmentation exception field.")


def _validate(cfg, base):
    scope = cfg["scope"]
    allowed = _networks(scope["allowed"], "scope.allowed")
    required = _networks(base["scope"]["allowed"], "base scope.allowed")
    if required and (not allowed or any(not any(n.subnet_of(b) for b in required) for n in allowed)):
        raise ValueError("Site scope cannot widen the base allowlist.")
    excluded = _networks(scope["exclude"], "scope.exclude")
    for net in _networks(base["scope"]["exclude"], "base scope.exclude"):
        if not any(net.subnet_of(n) for n in excluded):
            raise ValueError("Site exclusions must retain all base exclusions.")
    if (type(scope["max_addresses"]) is not int or
            not 1 <= scope["max_addresses"] <= base["scope"]["max_addresses"]):
        raise ValueError("Use a positive scope.max_addresses within the base limit.")
    output = cfg["output"]
    if output["format"] not in ("table", "json", "csv", "html", "pdf", "all"):
        raise ValueError("Invalid output.format.")
    keep = output["keep_snapshots"]
    if keep is not None and (type(keep) is not int or keep < 1):
        raise ValueError("output.keep_snapshots must be positive or null.")
    cve = cfg["cve"]
    if type(cve["live_lookup"]) is not bool:
        raise ValueError("cve.live_lookup must be true or false.")
    if type(cve["cache_ttl_days"]) is not int or cve["cache_ttl_days"] < 0:
        raise ValueError("cve.cache_ttl_days must be a nonnegative integer.")
    timeout = cve["request_timeout"]
    if type(timeout) not in (int, float) or not 0 < timeout <= 3600 or not math.isfinite(timeout):
        raise ValueError("cve.request_timeout must be positive and at most 3600 seconds.")
    _validate_policy(cfg)


def resolve(text):
    """Return a private job configuration and a separate, redacted UI projection."""
    overrides = parse(text)
    for section, value in overrides.items():
        if section not in EDITABLE:
            raise ValueError("Unknown or protected section. Use scope, output, cve, zones, conduits or segmentation_exceptions.")
        keys = EDITABLE[section]
        if keys and (not isinstance(value, dict) or set(value) - keys):
            raise ValueError(f"Unknown or protected key in {section}. Credentials cannot be stored here.")
    filename = overrides.get("output", {}).get("outfile")
    if filename is not None and (not isinstance(filename, str) or
                                 not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", filename)):
        raise ValueError("Use a simple output base name without directories or extension.")
    try:
        layer = parse(config.DEFAULT_CONFIG_PATH.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        layer = {}
    except (ValueError, OSError):
        raise ValueError("Cannot read the base YAML. Check data/config.yaml.") from None
    base = config._deep_merge(config._DEFAULTS, layer)
    if any(not isinstance(base[k], dict) for k in config._DEFAULTS):
        raise ValueError("Invalid base configuration section.")
    if type(base["scope"]["max_addresses"]) is not int:
        raise ValueError("Invalid base scope limit.")
    cfg = config._deep_merge(base, overrides)
    _validate(cfg, base)
    if type(cfg["audit"]["enabled"]) is not bool:
        raise ValueError("Invalid base audit setting.")
    if not all(isinstance(value, dict) for value in cfg["profiles"].values()):
        raise ValueError("Invalid base profile definition.")
    if not isinstance(cfg["scan"]["profile"], str) or cfg["scan"]["profile"] not in cfg["profiles"]:
        raise ValueError("Unknown base profile.")
    env = os.environ.get("NVD_API_KEY", "").strip()
    key = str(cfg["cve"].get("api_key") or "").strip()
    cfg["cve"]["api_key"] = env or key or None
    fields = []
    for section, defaults in config._DEFAULTS.items():
        for name in cfg["profiles"] if section == "profiles" else defaults:
            if section == "cve" and name == "api_key":
                continue
            source = ("Site" if name in overrides.get(section, {}) else
                      "Base YAML" if name in layer.get(section, {}) else "Built-in")
            value = cfg[section][name]
            if section == "profiles":
                value = {k: v for k, v in value.items() if k in profiles.PROFILES["safe"]}
            fields.append({"field": section + "." + name, "value": value, "source": source})
    for section in ("zones", "conduits", "segmentation_exceptions"):
        source = "Site" if section in overrides else "Base YAML" if section in layer else "Built-in"
        if section == "zones" and section in overrides and layer.get(section):
            source = "Base YAML + Site"
        fields.append({"field": section, "source": source, "value": cfg.get(section, {} if section == "zones" else [])})
    return cfg, {"fields": fields, "overrides": overrides,
                 "credential": "Environment" if env else "Base YAML" if key else "Absent"}
