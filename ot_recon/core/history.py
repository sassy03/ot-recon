# ot_recon/core/history.py
#
# Persists each scan's fully enriched/classified/risk-assessed dataset as a
# timestamped JSON snapshot, and diffs two snapshots against each other so
# asset changes (new/removed hosts, new/closed ports, vendor or firmware
# changes, new or resolved risk findings) are visible across runs. This is
# the groundwork for the "asset inventory over time" item on the roadmap.

import json
from datetime import datetime, timezone
from pathlib import Path

from ot_recon.core.paths import OUTPUT_DIR

HISTORY_DIR = OUTPUT_DIR / "history"

# Snapshot filenames sort correctly as strings because of this format.
_TS_FORMAT = "%Y%m%d_%H%M%S"

# Schema version for new snapshot files. Files written before this field
# existed are treated as version 0 by load_snapshot().
SCHEMA_VERSION = 1
LEGACY_SCHEMA_VERSION = 0


def _now_ts():
    return datetime.now().astimezone().strftime(_TS_FORMAT)


def save_snapshot(data, history_dir=None, meta=None, keep=None):
    """Persist the current scan's dataset as a timestamped JSON snapshot.
    `meta` (optional) is the scan context - profile, scope, coverage gaps,
    tool version - stored under "scan" so a report can be re-rendered
    later with its methodology intact. Older snapshots simply lack it.
    `keep` (optional) keeps only that many newest snapshots after writing.
    Returns the path written to."""

    history_dir = Path(history_dir) if history_dir else HISTORY_DIR
    history_dir.mkdir(parents=True, exist_ok=True)

    ts = _now_ts()

    payload = {
        "schema_version": SCHEMA_VERSION,
        "timestamp": ts,
        "host_count": len(data),
        "hosts": data,
    }
    if meta:
        payload["scan"] = meta

    # Two runs can finish in the same second. Never overwrite an existing
    # snapshot: add a zero-padded suffix so names still sort in write order.
    # "x" mode also prevents a race when two runs write at the same time.
    counter = 0
    while True:
        suffix = "" if counter == 0 else f"_{counter:04d}"
        path = history_dir / f"{ts}{suffix}.json"
        try:
            with open(path, "x", encoding="utf-8") as f:
                json.dump(payload, f, indent=2, default=str)
            break
        except FileExistsError:
            counter += 1

    prune_snapshots(history_dir, keep)

    print(f"[+] Snapshot saved to {path}")
    return path


def prune_snapshots(history_dir=None, keep=None):
    """Delete the oldest snapshots so at most `keep` remain.
    None or a value below 1 leaves the history untouched."""

    if keep is None:
        return []

    try:
        keep = int(keep)
    except (TypeError, ValueError):
        return []

    if keep < 1:
        return []

    snapshots = list_snapshots(history_dir)
    if len(snapshots) <= keep:
        return []

    removed = snapshots[:-keep]
    for path in removed:
        try:
            path.unlink()
        except FileNotFoundError:
            pass

    return removed


def list_snapshots(history_dir=None):
    """Return all snapshot paths, oldest first."""

    history_dir = Path(history_dir) if history_dir else HISTORY_DIR

    if not history_dir.exists():
        return []

    return sorted(history_dir.glob("*.json"))


def load_snapshot(path):
    with open(path, "r", encoding="utf-8") as f:
        payload = json.load(f)

    payload.setdefault("schema_version", LEGACY_SCHEMA_VERSION)
    return payload


def find_snapshot(argument, history_dir=None):
    """Resolve a snapshot argument: a path, a file name, or a bare timestamp."""

    path = Path(argument)

    if path.is_file():
        return path

    history_dir = Path(history_dir) if history_dir else HISTORY_DIR

    for candidate in (history_dir / path.name, history_dir / f"{path.name}.json"):
        if candidate.is_file():
            return candidate

    raise FileNotFoundError(f"snapshot not found: {argument}")


def _index_by_ip(hosts):
    return {h["ip"]: h for h in hosts}


def _finding_key(finding):
    """Identity for comparing findings across snapshots - text + CVE id,
    since severity/order aren't part of what defines 'the same finding'."""

    return (finding.get("finding", ""), finding.get("cve") or "")


def diff_snapshots(old_hosts, new_hosts):
    """Compare two host-list datasets (as produced by the pipeline) and
    return a structured diff:

    {
      "new_hosts": [ip, ...],
      "removed_hosts": [ip, ...],
      "host_changes": {
          ip: {
              "new_ports": [...], "closed_ports": [...],
              "vendor_change": (old, new) | None,
              "model_change": (old, new) | None,
              "firmware_change": (old, new) | None,
              "new_findings": [finding, ...],
              "resolved_findings": [finding, ...],
              "severity_change": (old, new) | None,
          },
          ...
      }
    }

    Only hosts present in both snapshots and with at least one detected
    change appear in host_changes - unchanged hosts are omitted entirely
    to keep the diff focused.
    """

    old_by_ip = _index_by_ip(old_hosts)
    new_by_ip = _index_by_ip(new_hosts)

    old_ips = set(old_by_ip)
    new_ips = set(new_by_ip)

    new_host_ips = sorted(new_ips - old_ips)
    removed_host_ips = sorted(old_ips - new_ips)

    host_changes = {}

    for ip in sorted(old_ips & new_ips):

        old_host = old_by_ip[ip]
        new_host = new_by_ip[ip]

        change = {}

        old_ports = {
            (p["port"], p.get("transport", "tcp"))
            for p in old_host.get("ot_ports", []) if p.get("state") == "open"
        }
        new_ports = {
            (p["port"], p.get("transport", "tcp"))
            for p in new_host.get("ot_ports", []) if p.get("state") == "open"
        }

        added_ports = sorted(new_ports - old_ports)
        closed_ports = sorted(old_ports - new_ports)

        if added_ports:
            change["new_ports"] = added_ports

        if closed_ports:
            change["closed_ports"] = closed_ports

        for field in ("vendor", "model", "firmware"):
            old_val = old_host.get(field)
            new_val = new_host.get(field)

            if old_val != new_val:
                change[f"{field}_change"] = (old_val, new_val)

        old_findings = {_finding_key(f): f for f in old_host.get("risks", [])}
        new_findings = {_finding_key(f): f for f in new_host.get("risks", [])}

        new_finding_keys = set(new_findings) - set(old_findings)
        resolved_finding_keys = set(old_findings) - set(new_findings)

        if new_finding_keys:
            change["new_findings"] = [new_findings[k] for k in new_finding_keys]

        if resolved_finding_keys:
            change["resolved_findings"] = [old_findings[k] for k in resolved_finding_keys]

        old_sev = old_host.get("risk_severity")
        new_sev = new_host.get("risk_severity")

        if old_sev != new_sev:
            change["severity_change"] = (old_sev, new_sev)

        if change:
            host_changes[ip] = change

    return {
        "new_hosts": new_host_ips,
        "removed_hosts": removed_host_ips,
        "host_changes": host_changes,
    }
