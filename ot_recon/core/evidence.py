"""Offline integrity checks. Hashes establish equality, not authorship."""
import hashlib
import io
import zipfile
import json
from pathlib import Path

from ot_recon.core import history, paths, storage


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
             ("risk", "cve", "advisories", "cve_evidence", "applicability", "classifier", "coverage", "zones")]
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


def package(source, destination, capture=None, check=None):
    """Preserve the original JSON bytes. Only accept an explicitly bound capture."""
    raw = history.find_snapshot(source).read_bytes()
    snapshot = history.migrate_snapshot(json.loads(raw.decode("utf-8")))
    expected = (snapshot.get("scan") or {}).get("capture_digest")
    if capture and not expected:
        raise ValueError("The snapshot has no recorded capture digest.")
    manifest = {"version": 1, "members": {}}
    members = manifest["members"]
    out = Path(destination)
    out.parent.mkdir(parents=True, exist_ok=True)
    with storage.output(out, binary=True) as stream:
        with zipfile.ZipFile(stream, "w") as archive:
            with archive.open("snapshot.json", "w", force_zip64=True) as target:
                members["snapshot.json"] = transfer(io.BytesIO(raw), target, check)
            if capture:
                with Path(capture).open("rb") as file, archive.open("capture.bin", "w", force_zip64=True) as target:
                    info = transfer(file, target, check)
                    if info != expected:
                        raise ValueError("Capture does not match the recorded digest.")
                    members["capture.bin"] = info
            archive.writestr("manifest.json", json.dumps(manifest, sort_keys=True))
        stream.flush()
        digest = fingerprint(Path(stream.name), check)
    return {"path": str(out), **digest, **manifest}


def verify(path, expected=None, check=None, *, include_snapshot=False):
    """Read a strict set of stored members without extracting paths."""
    with Path(path).open("rb") as stream:
        info = transfer(stream, check=check)
        if expected and info["sha256"] != expected.lower():
            raise ValueError("Archive does not match the supplied SHA-256.")
        stream.seek(0)
        with zipfile.ZipFile(stream) as archive:
            names = archive.namelist()
            allowed = {"snapshot.json", "manifest.json"}
            if len(set(names)) != len(names) or set(names) not in (allowed, allowed | {"capture.bin"}):
                raise ValueError("Missing, duplicate or unexpected archive members.")
            for entry in archive.infolist():
                if entry.compress_type != zipfile.ZIP_STORED or entry.flag_bits & 1:
                    raise ValueError("Only unencrypted, stored evidence members are supported.")
            if archive.getinfo("manifest.json").file_size > 8192:
                raise ValueError("Oversized evidence manifest.")
            manifest = json.loads(archive.read("manifest.json").decode("utf-8"))
            members = {}
            for name in sorted(set(names) - {"manifest.json"}):
                with archive.open(name) as source:
                    members[name] = transfer(source, check=check)
            if digest(manifest) != digest({"version": 1, "members": members}):
                raise ValueError("Evidence manifest mismatch.")
            result = {"path": str(path), "integrity": "verified", "external_digest": bool(expected),
                      **info, **manifest}
            if include_snapshot:
                raw = archive.read("snapshot.json")
                if hashlib.sha256(raw).hexdigest() != members["snapshot.json"]["sha256"]:
                    raise ValueError("Snapshot changed during verification.")
                result["snapshot"] = history.migrate_snapshot(json.loads(raw.decode("utf-8")))
            return result
