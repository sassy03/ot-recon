"""Versioned snapshot envelopes. Never infer observations or rewrite evidence."""

from . import communications

LEGACY_SCHEMA_VERSION = 0
SCHEMA_VERSION = 3


class SnapshotError(ValueError):
    """A JSON document that cannot be consumed as a supported inventory."""


def source_version(payload):
    if not isinstance(payload, dict) or not isinstance(payload.get("hosts"), list):
        raise SnapshotError("Snapshot must contain a host list.")
    version = payload.get("schema_version", LEGACY_SCHEMA_VERSION)
    if type(version) is not int or version < 0:
        raise SnapshotError("Snapshot schema_version must be a non-negative integer.")
    if version > SCHEMA_VERSION:
        raise SnapshotError(f"Unsupported snapshot schema {version} (maximum {SCHEMA_VERSION}).")
    if payload.get("scan") is not None and not isinstance(payload["scan"], dict):
        raise SnapshotError("Invalid snapshot scan metadata.")
    if any(not isinstance(host, dict) for host in payload["hosts"]):
        raise SnapshotError("Each snapshot host must be an object.")
    if version >= 2:
        count = payload.get("host_count")
        if type(count) is not int or count != len(payload["hosts"]):
            raise SnapshotError("Snapshot host_count does not match its inventory.")
        identifier = payload.get("snapshot_id")
        if "snapshot_id" not in payload or (identifier is not None and
                (not isinstance(identifier, str) or not identifier.strip())):
            raise SnapshotError("Snapshot requires a non-empty snapshot_id or explicit null.")
    if version == 3:
        scan = payload.get("scan") or {}
        expected = communication_count(scan)
        if expected is not None:
            data = communications.recorded(scan)
            try:
                communications.validate(data)
            except (KeyError, TypeError, ValueError, OverflowError) as exc:
                raise SnapshotError("Invalid snapshot communication evidence.") from exc
            quality = scan["passive"].get("quality")
            if isinstance(quality, dict) and type(quality.get("decoded")) is int:
                if data["packets"] > quality["decoded"]:
                    raise SnapshotError("Communication packets exceed decoded records.")
        number = payload.get("communication_count")
        if ("communication_count" not in payload or number != expected
                or (number is not None and type(number) is not int)):
            raise SnapshotError("Snapshot communication_count does not match its evidence.")
    return version


def communication_count(scan):
    try:
        count = communications.count(scan)
    except (KeyError, TypeError, ValueError, OverflowError) as exc:
        raise SnapshotError("Invalid snapshot communication evidence.") from exc
    if count is not None and scan.get("mode") != "passive":
        raise SnapshotError("Only passive assessments can contain recorded communications.")
    return count


def prior_identity(snapshot):
    """Keep existing decision keys when v3 adds only an unknown count."""
    if snapshot.get("schema_version") == 3 and snapshot.get("communication_count") is None:
        prior = dict(snapshot, schema_version=2)
        prior.pop("communication_count", None)
        return prior
    return snapshot


def _v0_to_v1(payload):
    # Unversioned inventory exports did not always include a count.
    return {**payload, "schema_version": 1, "host_count": len(payload["hosts"])}


def _v1_to_v2(payload):
    # A missing run ID stays unknown. Generating one here would orphan existing
    # acknowledgements and make two reads of the same file disagree.
    return {**payload, "schema_version": 2, "host_count": len(payload["hosts"]),
            "snapshot_id": payload.get("snapshot_id")}


def _v2_to_v3(payload):
    # A JSON inventory export may contain genuine v1 communication evidence.
    # Older captures cannot be reconstructed from ports or zone violations.
    count = communication_count(payload.get("scan") or {})
    if "communication_count" in payload and payload["communication_count"] != count:
        raise SnapshotError("Conflicting legacy communication_count extension.")
    return {**payload, "schema_version": 3, "communication_count": count}


_MIGRATIONS = {0: _v0_to_v1, 1: _v1_to_v2, 2: _v2_to_v3}


def migrate_snapshot(payload):
    """Return a current envelope without modifying the input or its nested data.

    Steps use copy-on-write. The host inventory and scan metadata are shared
    read-only so large inventories do not need a second full copy.
    """
    version = source_version(payload)
    result = dict(payload)
    while version < SCHEMA_VERSION:
        result = _MIGRATIONS[version](result)
        version += 1
        if source_version(result) != version:
            raise SnapshotError(f"Invalid migration to snapshot schema {version}.")
    return result
