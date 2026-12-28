# ot_recon/core/history.py
#
# Persists each scan's fully enriched/classified/risk-assessed dataset as a
# timestamped JSON snapshot, and diffs two snapshots against each other so
# asset changes (new/removed hosts, new/closed ports, vendor or firmware
# changes, new or resolved risk findings) are visible across runs. This is
# the groundwork for the "asset inventory over time" item on the roadmap.

from collections import Counter
import json
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from ot_recon.core import assurance, storage
from ot_recon.core.identity import normalized
from ot_recon.core.protocol_evidence import same_modbus_product
from ot_recon.core.paths import OUTPUT_DIR
from ot_recon.core.snapshot_schema import (
    LEGACY_SCHEMA_VERSION, SCHEMA_VERSION, SnapshotError, communication_count, migrate_snapshot, prior_identity, source_version,
)

HISTORY_DIR = OUTPUT_DIR / "history"

# Snapshot filenames sort correctly as strings because of this format.
_TS_FORMAT = "%Y%m%d_%H%M%S"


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
        "communication_count": communication_count(meta or {}),
        "timestamp": ts,
        "snapshot_id": uuid4().hex,
        "host_count": len(data),
        "hosts": data,
    }
    if meta:
        payload["scan"] = meta
    source_version(payload)

    # Two runs can finish in the same second. Never overwrite an existing
    # snapshot: add a zero-padded suffix so names still sort in write order.
    # Exclusive publication also prevents a race when two runs write at the same time.
    # Pruning can free the unsuffixed name while a newer suffix still exists.
    suffixes = (p.stem[len(ts) + 1:] for p in history_dir.glob(f"{ts}_*.json"))
    counter = max((int(n) + 1 for n in suffixes if n.isdecimal()), default=0)
    while True:
        suffix = "" if counter == 0 else f"_{counter:04d}"
        path = history_dir / f"{ts}{suffix}.json"
        try:
            with storage.output(path) as f:
                json.dump(payload, f, indent=2, default=str, allow_nan=False)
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
    """Read a supported snapshot at its original version (legacy API)."""
    with open(path, "r", encoding="utf-8") as f:
        payload = json.load(f)
    version = source_version(payload)
    payload.setdefault("schema_version", version)
    return payload


def load_current_snapshot(path):
    """Application read boundary. Migration is in memory only."""
    raw = load_snapshot(path)
    # load_snapshot already validated all rows in a current document.
    return raw if raw.get("schema_version") == SCHEMA_VERSION else migrate_snapshot(raw)


def migrate_copy(source, destination):
    """Write a separate current-schema JSON file without overwriting any file."""
    raw = load_snapshot(source)
    current = migrate_snapshot(raw)
    text = json.dumps(current, indent=2, allow_nan=False)
    target = Path(destination)
    target.parent.mkdir(parents=True, exist_ok=True)
    with storage.output(target) as stream:
        stream.write(text)
    return {"source": str(source), "path": str(target), "from_version": raw["schema_version"],
            "schema_version": current["schema_version"], "hosts": current["host_count"]}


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

    text = finding.get("finding", "")
    if text == "SNMP open (potential info disclosure, check for default community strings)":
        text = "Possible SNMP service (access controls unverified)"
    if text == "Modbus exposed (no authentication)":
        text = "Modbus exposed (verify authentication and access controls)"
    if finding.get("source") == "nvd_live":
        text = text.replace("(NVD live match,", "(NVD match,")
    return (text, finding.get("cve") or "")


def _finding_pair(old, new, detailed):
    # Disambiguate collisions only. Routine evidence wording/count changes
    # should not churn singleton findings.
    stable = detailed and all(isinstance(row.get("finding_id"), str) and row["finding_id"]
                              for rows in (old, new) for row in rows)
    if stable and all(len({r["finding_id"] for r in rows}) == len(rows) for rows in (old, new)):
        return ({row["finding_id"]: row for row in old}, {row["finding_id"]: row for row in new})
    collisions = set()
    if detailed:
        for rows in (old, new):
            counts = Counter(map(_finding_key, rows))
            collisions.update(k for k, n in counts.items() if n > 1)

    def index(rows):
        result = {}
        for row in rows:
            key = _finding_key(row)
            if key in collisions:
                detail = json.dumps([row.get("rule_id"), row.get("evidence"),
                                     row.get("related_ports")], sort_keys=True)
                key += (detail,)
            result[key] = row
        return result
    return index(old), index(new)


def diff_snapshots(old_hosts, new_hosts, *, detailed=False):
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

            if field == "model" and old_val != new_val and same_modbus_product(old_host, new_host):
                continue
            if old_val != new_val:
                change[f"{field}_change"] = (old_val, new_val)

        if detailed:
            values = (old_host.get("serial_number"), new_host.get("serial_number"))
            a, b = (normalized("serial_number", v) for v in values)
            if a and b and a != b:
                change["serial_number_change"] = values

        old_findings, new_findings = _finding_pair(
            old_host.get("risks", []), new_host.get("risks", []), detailed)

        new_finding_keys = set(new_findings) - set(old_findings)
        resolved_finding_keys = set(old_findings) - set(new_findings)

        if new_finding_keys:
            change["new_findings"] = [new_findings[k] for k in sorted(new_finding_keys)]

        if resolved_finding_keys:
            change["resolved_findings"] = [old_findings[k] for k in sorted(resolved_finding_keys)]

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


def _mode(scan):
    # Active snapshots before the explicit mode field stored the port plan.
    return scan.get("mode") or ("active" if "tcp_ports" in scan else "unknown")


def assessment_series(scan):
    mode = scan.get("mode")
    site = (scan.get("site_configuration") or {}).get("name") or scan.get("site")
    target = scan.get("target")
    if mode not in ("active", "passive") or not (site or target) or (mode == "active" and not target):
        return None
    # Capture paths change between runs. Only a managed site can join different paths.
    return mode, site, target if mode == "active" or not site else None


def _limitations(old, new):
    modes = _mode(old), _mode(new)
    reasons = []
    if any(mode not in ("active", "passive") for mode in modes):
        reasons.append("Acquisition metadata is incomplete.")
    if modes[0] != modes[1]:
        reasons.append("Acquisition modes differ.")
    if "passive" in modes:
        reasons.append("Passive capture silence cannot establish absence.")
        for label, scan in (("Baseline", old), ("Latest", new)):
            quality = (scan.get("passive") or {}).get("quality") or {}
            reasons.extend(f"{label} capture: {warning}" for warning in quality.get("warnings", []))
    if modes == ("active", "active"):
        if not new.get("tcp_ports") or "udp_scanned" not in new:
            reasons.append("The active port plan is incomplete.")
        if not new.get("target") or any(old.get(k) != new.get(k) for k in
                                        ("target", "scope", "excluded", "exclude_self")):
            reasons.append("Target scope or exclusions differ or are unknown.")
        if any(old.get(k) != new.get(k) for k in
               ("tcp_ports", "udp_scanned", "udp_ports", "deep_inspection", "cve_live", "profile")):
            reasons.append("Assessment settings differ.")
    return reasons


def _known(value):
    return str(value or "").strip().lower() not in {"", "unknown", "n/a", "unavailable"}


def _port_assessed(scan, host, port, transport):
    if transport == "udp" and not scan.get("udp_scanned"):
        return False
    plan = scan.get(f"{transport}_ports") or []
    entries = plan if isinstance(plan, (list, tuple)) else str(plan).split(",")
    for entry in entries:
        start, _, end = str(entry).partition("-")
        try:
            if int(start) <= port <= int(end or start):
                break
        except ValueError:
            continue
    else:
        return False
    # Filtered (including Nmap open|filtered) never establishes closure.
    return all(p.get("state") == "closed"
               for key in ("ports", "ot_ports") for p in host.get(key, [])
               if (p.get("port"), p.get("transport", "tcp")) == (port, transport))


def _compare_conflicts(diff, previous, hosts):
    """Compare sets, ignoring capture order, repetition, and source timestamps."""
    for ip, host in hosts.items():
        prior = previous.get(ip, {}).get("identity_conflicts") or {}
        current = host.get("identity_conflicts") or {}
        if not prior and not current:
            continue
        change = diff["host_changes"].setdefault(ip, {})
        for field in sorted(prior.keys() | current.keys()):
            # The scalar winner may depend entirely on packet order.
            change.pop(f"{field}_change", None)
            old = prior.get(field, [])
            new = current.get(field, [])
            if {normalized(field, v) for v in old} != {normalized(field, v) for v in new}:
                change.setdefault("identity_conflict_changes", {})[field] = {
                    "before": old, "after": new,
                }
        if "resolved_findings" in change:
            change["unverified_findings"] = change.pop("resolved_findings")
        if not change:
            del diff["host_changes"][ip]


def compare_snapshots(old, new, *, detailed=True):
    """Qualify list-level deltas with acquisition context without mutating inputs."""
    before, after = old.get("scan") or {}, new.get("scan") or {}
    diff = diff_snapshots(old["hosts"], new["hosts"], detailed=detailed)
    hosts = _index_by_ip(new["hosts"])
    _compare_conflicts(diff, _index_by_ip(old["hosts"]), hosts)
    if not before and not after:
        return diff  # Preserve pre-metadata automation, including severity gates.

    reasons = _limitations(before, after)
    policy_delta = assurance.compare(before, after) if detailed else None
    if policy_delta:
        diff["assurance"] = policy_delta
        if policy_delta["status"] != "same_policy":
            reasons.append("Segmentation policy differs or is unavailable.")
    if detailed and before.get("assessment") and after.get("assessment"):
        for key in ("settings", "rules", "knowledge", "policy"):
            if before["assessment"].get(key) != after["assessment"].get(key):
                reasons.append(f"Assessment {key} changed.")
    comparable = not reasons and _mode(after) == "active"
    if reasons:
        diff["limitations"] = reasons
    if not comparable and diff["removed_hosts"]:
        diff["unobserved_hosts"] = diff["removed_hosts"]
        diff["removed_hosts"] = []

    for ip, change in list(diff["host_changes"].items()):
        host = hosts[ip]
        coverage = host.get("coverage") or {}
        full = coverage.get("status") == "full" and not coverage.get("gaps")
        for field in ("firmware", "vendor", "model"):
            key = f"{field}_change"
            if key in change and not all(map(_known, change[key])):
                prior, current = change.pop(key)
                if _known(prior):
                    change.setdefault("identity_unavailable", []).append(field)
                elif _known(current):
                    change.setdefault("identity_observed", {})[field] = current

        for port in change.pop("closed_ports", []):
            assessed = comparable and full and _port_assessed(after, host, *port)
            key = "no_longer_open" if assessed else "unassessed_ports"
            change.setdefault(key, []).append(port)

        if "resolved_findings" in change and (
            not comparable or not full or "identity_unavailable" in change
            or "unassessed_ports" in change
        ):
            change["unverified_findings"] = change.pop("resolved_findings")
        if not change:
            del diff["host_changes"][ip]
    return diff
