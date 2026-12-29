"""Chronological review of saved passive assessments. Never synthesize missing traffic."""
from pathlib import Path

from . import communications, evidence, history, instants, policy_view, report_context, topology

MAX_FRAMES = 30
MAX_ROWS = 100_000
KEY = ("section", "interface", "src", "dst", "transport", "port")


def _object(value):
    return value if isinstance(value, dict) else {}


def _instant(value):
    try:
        return instants.parse(value)
    except ValueError:
        return None


def _metadata(snapshot):
    scan = snapshot.get("scan") or {}
    data = communications.recorded(scan)
    if data is None:
        raise ValueError("Recorded communications unavailable for this snapshot.")
    quality = _object(scan["passive"].get("quality"))
    first, last = (_instant(quality.get(key)) for key in ("first_seen", "last_seen"))
    if first and last and first > last:
        raise ValueError("Invalid capture window.")
    time = last or _instant(scan.get("finished"))
    assessment = _object(scan.get("assessment"))
    ports = _object(_object(assessment.get("knowledge")).get("ports.yaml")).get("sha256")
    series = history.assessment_series({**scan, "site_configuration": _object(scan.get("site_configuration"))})
    site = series[1] if series else None
    if series and any(value is not None and (not isinstance(value, str) or not value.strip()) for value in series):
        raise ValueError("Invalid recording source metadata.")
    digest = _object(scan.get("capture_digest")).get("sha256")
    return dict(first=first, last=last, time=time, site=site, series=series, ports=ports,
                digest=digest, identifier=snapshot.get("snapshot_id"),
                scope=[scan.get(k) for k in ("scope", "excluded", "exclude_self")],
                scope_known="scope" in scan, interfaces=quality.get("interfaces"),
                sections=quality.get("sections"), count=len(data["flows"]))


def _same_run(a, b):
    return any(a[k] and a[k] == b[k] for k in ("identifier", "digest"))


def _compatible(a, b):
    return (a["series"] == b["series"] and a["series"] is not None and a["scope"] == b["scope"]
            and not (a["ports"] and b["ports"] and a["ports"] != b["ports"]))


def _compare(before, after, a, b):
    limits, blocks = [], []
    if a["site"] != b["site"]:
        blocks.append("Site identities differ or only one site is known.")
    elif not a["site"] and (a["series"] != b["series"] or a["series"] is None):
        limits.append("Explicit comparison across unverified capture sources. Confirm the observation point.")
    if a["scope"] != b["scope"]:
        blocks.append("Capture scope or exclusions changed.")
    elif not a["scope_known"] or not b["scope_known"]:
        limits.append("Capture scope metadata is incomplete.")
    if a["ports"] and b["ports"] and a["ports"] != b["ports"]:
        blocks.append("Service selection maps differ.")
    elif not a["ports"] or not b["ports"]:
        limits.append("Service map equivalence is unverified.")
    if not a["last"] or not b["last"]:
        limits.append("Capture end unavailable. Assessment finish order does not establish packet order.")
    elif not b["first"] or not a["first"]:
        limits.append("Capture window boundaries are incomplete.")
    elif b["first"] <= a["last"]:
        limits.append("Capture windows overlap or touch.")
    for label, frame, meta in (("Earlier", before, a), ("Later", after, b)):
        if any(type(meta[k]) is not int or meta[k] != 1 for k in ("sections", "interfaces")) or any(
                (r["section"], r["interface"]) != (0, 0) for r in frame["communications"]["flows"]):
            blocks.append(f"{label} interface correspondence cannot be established from capture-local IDs.")
        limits.extend(f"{label} capture: {w}" for w in frame["warnings"])
        if any(r["timed_packets"] < r["packets"] for r in frame["communications"]["flows"]):
            limits.append(f"{label} selection contains untimed packets.")
    result = dict(status="withheld" if blocks else "limited" if limits else "comparable",
                  limitations=blocks + limits, counts=None, changes=[])
    result["policy"] = policy_view.compare(before.get("policy"), after.get("policy"), bool(blocks))
    if blocks:
        return result

    def keyed(frame):
        return {tuple(row[k] for k in KEY): (i, row["packets"])
                for i, row in enumerate(frame["communications"]["flows"])}

    old, new = keyed(before), keyed(after)
    counts = dict(newly_observed=0, not_observed=0, count_changed=0, unchanged=0)
    for key in sorted(old.keys() | new.keys()):
        i, previous = old.get(key, (None, None))
        j, current = new.get(key, (None, None))
        kind = ("newly_observed" if i is None else "not_observed" if j is None else
                "count_changed" if previous != current else "unchanged")
        counts[kind] += 1
        if kind != "unchanged":
            result["changes"].append(dict(kind=kind, before=i, after=j))
    result["counts"] = counts
    return result


def _frame(snapshot, path, meta):
    frame = topology.project(snapshot, path.name)
    frame.update(time=instants.iso(meta["time"]) if meta["time"] else None,
                 clock="capture end" if meta["last"] else "assessment finish" if meta["time"] else "unknown",
                 first_seen=instants.iso(meta["first"]) if meta["first"] else None,
                 comparison=None)
    return frame


def build(path, *, against=None, limit=20, check=lambda: None):
    """Use a metadata pass to retain only the requested projections in memory."""
    if type(limit) is not int or not 2 <= limit <= MAX_FRAMES:
        raise ValueError(f"Choose a playback limit between 2 and {MAX_FRAMES}.")
    path = Path(path)
    anchor = history.load_current_snapshot(path)
    end = _metadata(anchor)
    if end["count"] > MAX_ROWS:
        raise ValueError("Playback exceeds 100,000 service rows. Use single snapshot topology.")
    skipped = 0
    candidates = []
    if against is not None:
        earlier = Path(against)
        old = history.load_current_snapshot(earlier)
        prior = _metadata(old)
        if path.resolve() == earlier.resolve() or _same_run(prior, end):
            raise ValueError("Choose two distinct assessments and recordings.")
        if bool(prior["last"]) != bool(end["last"]) or not prior["time"] or not end["time"]:
            raise ValueError("Cannot establish a shared time basis for playback.")
        if prior["time"] >= end["time"]:
            raise ValueError("The baseline must be earlier than the selected assessment.")
        candidates.append((earlier, prior, evidence.digest(old)))
    else:
        if not report_context.managed(path):
            raise ValueError("Automatic playback requires managed history. Supply --against for external snapshots.")
        if not end["time"] or end["series"] is None:
            raise ValueError("Cannot establish recording source and chronology for automatic playback.")
        for source in history.list_snapshots():
            check()
            if not report_context.managed(source) or source.resolve() == path.resolve():
                continue
            try:
                snapshot = history.load_current_snapshot(source)
                if snapshot["communication_count"] is None:
                    continue
                meta = _metadata(snapshot)
                if not _compatible(meta, end) or not meta["time"] or bool(meta["last"]) != bool(end["last"]):
                    continue
                if meta["time"] < end["time"] and not _same_run(meta, end):
                    candidates.append((source, meta, evidence.digest(snapshot)))
            except (OSError, ValueError, TypeError, RecursionError):
                skipped += 1
    # Equal end instants cannot establish which observation came first.
    # Select one deterministically and disclose excluded ties.
    candidates.sort(key=lambda item: (item[1]["time"], item[0].name), reverse=True)
    chosen = []
    total = end["count"]
    for source, meta, digest in candidates:
        if any(_same_run(meta, m) or meta["time"] == m["time"] for _, m, _ in chosen):
            skipped += 1
            continue
        if len(chosen) == limit - 1:
            break
        total += meta["count"]
        if total > MAX_ROWS:
            raise ValueError("Playback exceeds 100,000 service rows. Reduce the frame limit.")
        chosen.append((source, meta, digest))
    if not chosen:
        raise ValueError("No comparable earlier recording found. Check source, scope and timestamps.")
    frames, previous = [], None
    for source, meta, digest in reversed(chosen):
        check()
        if against is None and not report_context.managed(source):
            raise ValueError("History changed during playback preparation. Refresh and retry.")
        snapshot = history.load_current_snapshot(source)
        if evidence.digest(snapshot) != digest:
            raise ValueError("History changed during playback preparation. Refresh and retry.")
        frame = _frame(snapshot, source, meta)
        if previous:
            frame["comparison"] = _compare(frames[-1], frame, previous, meta)
        frames.append(frame)
        previous = meta
    check()
    latest = _frame(anchor, path, end)
    latest["comparison"] = _compare(frames[-1], latest, previous, end)
    frames.append(latest)
    return dict(version=1, frames=frames, skipped=skipped, selection="explicit" if against else "automatic",
                caution="Passive silence cannot establish removal. Counts reflect different capture windows, "
                        "not rates. Verify the same observation point before drawing conclusions.")
