"""Offline integrity checks. Hashes establish equality, not authorship."""
import hashlib
import json
from pathlib import Path

from ot_recon.core import paths


def digest(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(raw.encode()).hexdigest()


def transfer(source, target=None, check=None):
    sha = hashlib.sha256()
    size = 0
    while chunk := source.read(1024 * 1024):
        if check:
            check()
        if target is not None:
            target.write(chunk)
        sha.update(chunk)
        size += len(chunk)
    return {"sha256": sha.hexdigest(), "bytes": size}


def fingerprint(path, check=None):
    with path.open("rb") as stream:
        return transfer(stream, check=check)


def assessment(scan, config):
    """Include only explicitly selected non-secret assessment inputs."""
    settings = {key: scan.get(key) for key in ("mode", "profile", "tcp_ports", "udp_ports",
                "deep_inspection", "udp_scanned", "cve_live", "scope", "excluded", "exclude_self")}
    policy = {key: config.get(key) or default for key, default in (("zones", {}), ("conduits", []))}
    rules = [Path(__file__).with_name(name + ".py") for name in
             ("risk", "cve", "applicability", "classifier", "coverage", "zones")]
    knowledge = [paths.CVE_DB_YAML, paths.KEV_YAML, paths.PORTS_YAML]

    def files(items):
        result = {}
        for path in items:
            try:
                result[path.name] = fingerprint(path)["sha256"]
            except OSError:
                result[path.name] = None
        return result

    return {"version": 1, "settings": digest(settings), "policy": digest(policy),
            "rules": files(rules), "knowledge": files(knowledge)}


def identify(host):
    for item in host.get("risks", []):
        if item.get("cve"):
            item["rule_id"] = "cve:" + ",".join(sorted(c.strip() for c in str(item["cve"]).split(",")))
        if item.get("rule_id"):
            item["finding_id"] = digest([host["ip"], item["rule_id"], item.get("slot"),
                                         item.get("subject")])
