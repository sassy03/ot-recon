"""Local approvals and review decisions, separate from retained scan history."""

import hashlib
import ipaddress
import json
import re
import sqlite3
from contextlib import contextmanager, closing
from datetime import datetime, timezone

from ot_recon.core import drift, history, runner
from ot_recon.core.paths import OUTPUT_DIR

DATABASE = OUTPUT_DIR / "reviews.sqlite3"
PREFIX = "approved:"
ACTIONS = ("list", "show", "approve", "revoke", "window", "cancel", "ack", "reopen")


def approved(ref):
    return str(ref).startswith(PREFIX)


def _name(value):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", value or ""):
        raise ValueError("Use a baseline name of 1-64 letters, digits, dots, underscores or hyphens.")
    return value


def _digest(data):
    # Match persisted JSON even for integer slot keys and tuple-valued fields.
    canonical = json.loads(json.dumps(data, default=str))
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode()).hexdigest()


def _time(value):
    """Require absolute instants. Accept nanosecond capture times on Python 3.10."""
    if not isinstance(value, str) or not re.fullmatch(
        r"\d{4}-\d\d-\d\dT\d\d:\d\d(?::\d\d(?:\.\d{1,9})?)?(?:Z|[+-]\d\d:[0-5]\d)", value
    ):
        raise ValueError("Use ISO 8601 with an explicit offset, e.g. 2026-06-01T09:00:00Z.")
    fraction = re.search(r"\.(\d+)", value)
    nanos = (fraction[1] if fraction else "").ljust(9, "0")
    text = re.sub(r"\.\d+", "." + nanos[:6], value)
    try:
        instant = datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(timezone.utc)
        return instant, int(nanos[6:])
    except (OverflowError, ValueError) as exc:
        raise ValueError("Invalid review time.") from exc


@contextmanager
def _database(write=False):
    try:
        DATABASE.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(DATABASE)) as db, db:
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            db.execute("CREATE TABLE IF NOT EXISTS baselines "
                       "(name TEXT PRIMARY KEY, digest TEXT, snapshot TEXT)")
            db.execute("CREATE TABLE IF NOT EXISTS journal "
                       "(id INTEGER PRIMARY KEY, name TEXT, entry TEXT)")
            yield db
    except sqlite3.Error as exc:
        raise ValueError(f"Review database error: {exc}") from exc


def _state(db, name):
    entries = [dict(json.loads(text), id=seq) for seq, text in db.execute(
        "SELECT id, entry FROM journal WHERE name=? ORDER BY id", (name,))]
    if not entries:
        raise ValueError(f"Unknown approved baseline: {name}")
    windows, acknowledgements = {}, {}
    for item in entries:
        action = item["action"]
        if action == "window":
            windows[item["id"]] = item
        elif action == "cancel":
            windows.pop(item["window_id"])
        elif action == "ack":
            acknowledgements[item["event_id"]] = item
        elif action == "reopen":
            acknowledgements.pop(item["event_id"])
    return {"name": name, "approval": entries[0], "revoked": entries[-1]["action"] == "revoke",
            "windows": list(windows.values()), "acknowledgements": acknowledgements,
            "history": entries}


def _iso(precise):
    instant, tail = precise
    if not tail:
        return instant.isoformat()
    return instant.isoformat(timespec="microseconds")[:-6] + f"{tail:03d}+00:00"


def _window(args):
    start, end = _time(args.start), _time(args.end)
    if start >= end:
        raise ValueError("Window end must follow its start.")
    ip = str(ipaddress.ip_address(args.ip)) if args.ip else None
    if args.kind and not re.fullmatch("[a-z_]{1,64}", args.kind):
        raise ValueError("Use a drift event kind such as firmware_change.")
    return {"start": _iso(start), "end": _iso(end), "ip": ip, "kind": args.kind}


def _interval(snapshot, host, field=None):
    scan = snapshot.get("scan") or {}
    if scan.get("mode") == "passive":
        rows = (host.get("identity_evidence") or {}).get(field, [])
        observed = [row for row in rows if row.get("kind") == "observed"]
        if observed:
            try:
                intervals = [(row.get("first_seen"), row.get("last_seen")) for row in observed]
                if any(_time(a) > _time(b) for a, b in intervals):
                    return None, None
                return min((a for a, _ in intervals), key=_time), max((b for _, b in intervals), key=_time)
            except ValueError:
                return None, None
        quality = (scan.get("passive") or {}).get("quality") or {}
        source = host if host.get("first_seen") and host.get("last_seen") else quality
        return source.get("first_seen"), source.get("last_seen")
    stamp = snapshot.get("timestamp")
    return scan.get("started") or stamp, scan.get("finished") or stamp


def _maintenance(windows, event, interval):
    candidates = [w for w in windows if w["ip"] in (None, event["ip"])
                  and w["kind"] in (None, event["kind"])]
    if not candidates:
        return "no_window", []
    try:
        first, last = map(_time, interval)
    except ValueError:
        return "unknown", []
    if last < first:
        return "unknown", []
    inside, overlap = [], []
    for window in candidates:
        start, end = _time(window["start"]), _time(window["end"])
        if start <= first and last < end:
            inside.append(window["id"])
        elif first < end and last >= start:
            overlap.append(window["id"])
    if inside:
        return "inside", inside
    return ("overlap", overlap) if overlap else ("outside", [])


def _validate_inventory(snapshot):
    hosts = snapshot["hosts"]
    if any(not isinstance(h, dict) or not isinstance(h.get("ip"), str) or not h["ip"].strip()
           for h in hosts):
        raise ValueError("Invalid snapshot host.")
    if len({h["ip"] for h in hosts}) != len(hosts):
        raise ValueError("Review requires one host record per IP address.")


def _compare(db, state, latest):
    _validate_inventory(latest)
    if state["revoked"]:
        raise ValueError("Approved baseline has been revoked.")
    name = state["name"]
    frozen = db.execute("SELECT digest, snapshot FROM baselines WHERE name=?", (name,)).fetchone()
    if not frozen:
        raise ValueError("Missing approved baseline data.")
    digest, payload = frozen
    baseline = json.loads(payload)
    if _digest(baseline) != digest or digest != state["approval"]["digest"]:
        raise ValueError("Approved baseline integrity check failed.")
    # Check the frozen bytes' original JSON representation before migration.
    baseline = history.migrate_snapshot(baseline)
    diff = history.compare_snapshots(baseline, latest)
    result = drift.analyse(diff, latest["hosts"], include_fields=True)
    hosts = {h["ip"]: h for h in latest["hosts"]}
    scan = latest.get("scan") or {}
    # Inline comparisons acquire a run ID before export, before a snapshot timestamp exists.
    run = scan.get("review_run_id") or latest.get("snapshot_id") or latest.get("timestamp")
    context = {k: v for k, v in scan.items() if k != "change_review"}
    comparison = _digest([name, digest, run, context, sorted(latest["hosts"], key=lambda h: h["ip"])])
    # New identity events can shift sort positions. Preserve the original
    # ordinal for unchanged events, even after an operator reopens one.
    prior = history.compare_snapshots(baseline, latest, detailed=False)
    legacy = {}
    for ordinal, item in enumerate(drift.analyse(prior, latest["hosts"])["events"]):
        legacy.setdefault(_digest(item), []).append(ordinal)
    pending = 0
    for index, event in enumerate(result["events"]):
        field = event.pop("attribute", None)
        positions = legacy.get(_digest(event))
        ordinal = positions.pop(0) if positions else f"extended-{index}"
        event_id = _digest([comparison, ordinal, event])[:24]
        interval = _interval(latest, hosts.get(event["ip"], {}), field)
        status, ids = _maintenance(state["windows"], event, interval)
        ack = state["acknowledgements"].get(event_id)
        event.update(event_id=event_id, maintenance=status, window_ids=ids,
                     observation=list(interval), acknowledgement=ack)
        pending += ack is None
    result["review"] = {"baseline": name, "approval": state["approval"],
                        "windows": state["windows"], "pending": pending,
                        "acknowledged": len(result["events"]) - pending}
    diff["reviewed_drift"] = result
    return diff, baseline.get("timestamp")


def compare(reference, latest):
    name = _name(reference.removeprefix(PREFIX))
    with _database() as db:
        return _compare(db, _state(db, name), latest)


def execute(args):
    action = args.action
    write = action not in ("list", "show")
    if write and not (args.note or "").strip():
        raise ValueError("A non-empty --note is required for each review decision.")
    if action in ("approve", "ack", "reopen"):
        if not args.snapshot:
            raise ValueError("Specify --snapshot explicitly.")
        path = history.find_snapshot(args.snapshot)
        snapshot = history.load_current_snapshot(path)
        _validate_inventory(snapshot)
    with _database(write) as db:
        if action == "list":
            names = db.execute("SELECT name FROM baselines ORDER BY name")
            baselines = []
            for (n,) in names:
                state = _state(db, n)
                baselines.append({k: state[k] for k in ("name", "approval", "revoked")})
            return {"baselines": baselines}
        name = _name(args.name)
        if action == "show":
            return _state(db, name)
        entry = {"action": action, "operator": runner.current_user(), "note": args.note.strip(),
                 "at": datetime.now(timezone.utc).isoformat()}
        if action == "approve":
            if db.execute("SELECT 1 FROM baselines WHERE name=?", (name,)).fetchone():
                raise ValueError("Baseline name already used. Choose a new name.")
            digest = _digest(snapshot)
            entry.update(digest=digest, source=path.name, timestamp=snapshot.get("timestamp"),
                         host_count=len(snapshot["hosts"]))
            db.execute("INSERT INTO baselines VALUES (?, ?, ?)", (name, digest, json.dumps(snapshot)))
        else:
            state = _state(db, name)
            if state["revoked"]:
                raise ValueError("Approved baseline has been revoked.")
            if action == "window":
                entry.update(_window(args))
            elif action == "cancel":
                if args.window_id not in {w["id"] for w in state["windows"]}:
                    raise ValueError("Specify an active --window-id for this baseline.")
                entry.update(window_id=args.window_id)
            elif action in ("ack", "reopen"):
                diff, _ = _compare(db, state, snapshot)
                event = next((e for e in diff["reviewed_drift"]["events"]
                              if e["event_id"] == args.event), None)
                if not event:
                    raise ValueError("Unknown or stale --event for this baseline and snapshot.")
                if bool(event["acknowledgement"]) == (action == "ack"):
                    raise ValueError("Event already has the requested review status.")
                entry.update(event_id=args.event, source=path.name, kind=event["kind"],
                             ip=event["ip"], summary=event["summary"], severity=event["severity"],
                             observation=event["observation"], maintenance=event["maintenance"],
                             window_ids=event["window_ids"])
            elif action != "revoke":
                raise ValueError("Invalid review action.")
        cursor = db.execute("INSERT INTO journal(name, entry) VALUES (?, ?)", (name, json.dumps(entry)))
        return dict(entry, id=cursor.lastrowid, name=name)
