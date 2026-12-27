"""Read-only report inputs. Automatic selection never controls drift gates."""

import json

from . import dispositions, history, instants, quality


def managed(path):
    """Only join local history for a direct, unaliased history file."""
    try:
        return (not history.HISTORY_DIR.is_symlink() and not path.is_symlink()
                and path.parent.resolve() == history.HISTORY_DIR.resolve()
                and path.suffix.lower() == ".json" and path.stat().st_nlink == 1)
    except OSError:
        return False


def _compatible(before, after):
    old = before.get("scan") or {}
    new = after.get("scan") or {}
    if not old and not new:
        # Pre-metadata reports previously compared adjacent files. Require overlap.
        ips = {h.get("ip") for h in before["hosts"] if h.get("ip")}
        return any(h.get("ip") in ips for h in after["hosts"])
    mode = history._mode(new)
    series = history.assessment_series(dict(new, mode=mode))
    if not series or series != history.assessment_series(dict(old, mode=history._mode(old))):
        return False
    keys = ("scope", "excluded", "exclude_self", "deep_inspection", "profile", "cve_live")
    if mode == "active":
        keys += ("tcp_ports", "udp_ports", "udp_scanned")
    if any(old.get(k) != new.get(k) for k in keys):
        return False
    # Knowledge and rule updates are surfaced by compare_snapshots as limitations.
    prior, current = old.get("assessment") or {}, new.get("assessment") or {}
    return all(prior.get(k) == current.get(k) for k in ("settings", "policy"))


def automatic(latest, source=None):
    """Newest compatible predecessor by absolute finish time, retaining one diff."""
    missing = "No comparable earlier assessment found for this scope and acquisition settings."
    if source is not None and not managed(source):
        return None, None, "External snapshot. Automatic local comparison is disabled."
    scan = latest.get("scan") or {}
    try:
        finish = instants.parse(scan["finished"]) if scan.get("finished") else None
        paths = history.list_snapshots()
    except (ValueError, OSError):
        return None, None, "Cannot establish assessment order or read local history."
    best = None
    skipped = 0
    for path in reversed(paths):
        if not managed(path) or (source and path.resolve() == source.resolve()):
            continue
        try:
            prior = history.load_current_snapshot(path)
            previous = prior.get("scan") or {}
            if latest.get("snapshot_id") and prior.get("snapshot_id") == latest["snapshot_id"]:
                continue
            if finish:
                if not previous.get("finished"):
                    continue
                stamp = instants.parse(previous["finished"])
                if stamp >= finish or (best and stamp <= best[0]):
                    continue
            else:
                if previous.get("finished") or (source and path.name >= source.name):
                    continue
                stamp = path.name
            if not _compatible(prior, latest):
                continue
            diff = history.compare_snapshots(prior, latest)
            best = stamp, diff, prior.get("timestamp") or previous.get("finished") or path.name, path.name
            if not finish:
                break
        except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, RecursionError):
            skipped += 1
    warning = f" Skipped {skipped} unreadable candidate(s)." if skipped else ""
    if not best:
        return None, None, missing + warning
    _, diff, timestamp, name = best
    if not scan:
        reason = "Legacy comparison by shared address and filename order. Scope and acquisition are unknown."
    elif finish:
        reason = "Latest matching scope and acquisition settings by assessment finish time."
    else:
        reason = "Matching scope and acquisition settings by filename order. Finish time unavailable."
    return diff, timestamp, f"Automatic baseline {name}. {reason}" + warning


def review(snapshot, source=None):
    """Use original snapshot coordinates before historical components are derived."""
    if source is not None and not managed(source):
        return dict(quality.assess(snapshot), journal_error="External snapshot. Local decisions were not loaded.")
    if source is None:
        # Follow save_snapshot's JSON representation for transient tuples and integer slot keys.
        # An empty name cannot match a persisted file but permits evidence-based carry-forward.
        snapshot = json.loads(json.dumps(snapshot, default=str))
    try:
        return dispositions.assessment(snapshot, source.name if source else "")
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return dict(quality.assess(snapshot), journal_error="Review data unavailable for this assessment.")
