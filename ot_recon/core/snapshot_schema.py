"""Versioned snapshot envelopes. Never infer observations or rewrite evidence."""

LEGACY_SCHEMA_VERSION = 0
SCHEMA_VERSION = 2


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
    if version == 2:
        count = payload.get("host_count")
        if type(count) is not int or count != len(payload["hosts"]):
            raise SnapshotError("Snapshot host_count does not match its inventory.")
        identifier = payload.get("snapshot_id")
        if "snapshot_id" not in payload or (identifier is not None and
                (not isinstance(identifier, str) or not identifier.strip())):
            raise SnapshotError("Snapshot requires a non-empty snapshot_id or explicit null.")
    return version


def _v0_to_v1(payload):
    # Unversioned inventory exports did not always include a count.
    return {**payload, "schema_version": 1, "host_count": len(payload["hosts"])}


def _v1_to_v2(payload):
    # A missing run ID stays unknown. Generating one here would orphan existing
    # acknowledgements and make two reads of the same file disagree.
    return {**payload, "schema_version": 2, "host_count": len(payload["hosts"]),
            "snapshot_id": payload.get("snapshot_id")}


_MIGRATIONS = {0: _v0_to_v1, 1: _v1_to_v2}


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
