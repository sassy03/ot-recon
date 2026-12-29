"""Append-only operator judgements on individual saved finding occurrences."""

import sqlite3
from contextlib import closing
from datetime import datetime, timezone

from . import carryforward, cve_evidence, evidence, history, quality, runner
from .coverage import finding_for_display
from .paths import OUTPUT_DIR

DATABASE = OUTPUT_DIR / "dispositions.sqlite3"
STATES = ("confirmed", "not_applicable", "false_positive", "needs_evidence", "reopened")
OPEN = ("pending", "needs_evidence", "reopened")


class StaleDecision(ValueError):
    """The snapshot or decision has changed since selection."""


def _label(value):
    return str(value) if type(value) in (int, str, float) else ""


def _findings(snapshot, scope):
    # Include coordinates so repeated rules, slots and even identical rows stay independent.
    for h, host in enumerate(snapshot["hosts"]):
        risks = host.get("risks")
        if not isinstance(risks, list):
            continue
        for i, risk in enumerate(risks):
            if not isinstance(risk, dict):
                continue
            title = _label(risk.get("finding"))
            rule = _label(risk.get("rule_id") or risk.get("cve") or title)
            if not rule.strip():
                continue
            display = finding_for_display(risk)
            yield dict(id=evidence.digest([scope, h, i]), host=h, index=i,
                       ip=_label(host.get("ip")), finding=_label(display.get("finding")), rule=rule,
                       cve=_label(risk.get("cve")), slot=_label(risk.get("slot")),
                       severity=_label(risk.get("severity")), detection=_label(display.get("detection")),
                       recommendation=_label(display.get("recommendation")), history=[],
                       applicability_lines=cve_evidence.lines(cve_evidence.view(host, risk)))


def _check_database():
    if DATABASE.is_symlink() or (DATABASE.exists() and DATABASE.stat().st_nlink != 1):
        raise OSError("Unsafe journal path")


def _project(db, snapshot, name, scope, rows):
    try:
        return carryforward.project(db, snapshot, name, scope, rows), None
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError):
        return {}, "Carry-forward unavailable. Check retained snapshot data and timestamps."


def assessment(snapshot, name):
    """Read one consistent decision view for the dashboard and local HTML exports."""
    result = quality.assess(snapshot)
    try:
        attach(result, snapshot, name)
    except (sqlite3.Error, OSError):
        result["journal_error"] = "Review journal unavailable. Decisions cannot be read or saved."
    return result


def attach(result, snapshot, name):
    scope = evidence.digest([name, history.prior_identity(snapshot)])
    rows = {(r["host"], r["index"]): r for r in _findings(snapshot, scope)}
    unmatched = []
    for h, host in enumerate(result["assets"]):
        for review in host["reviews"]:
            row = rows.get((h, review["index"]))
            if row is None or row.get("requested"):
                unmatched.append(dict(review, ip=host["ip"], requested=True, state="pending", history=[]))
                continue
            row.update(requested=True, severity=review["severity"], reason=review["reason"])
    by_id = {r["id"]: r for r in rows.values()}
    _check_database()
    # A rolled-back first transaction can leave a zero-byte SQLite file.
    if DATABASE.exists() and DATABASE.stat().st_size:
        with closing(sqlite3.connect(DATABASE.absolute().as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN")
            for event in db.execute("""SELECT finding, revision, state, operator, recorded, note
                    FROM decisions WHERE scope=? ORDER BY revision""", (scope,)):
                if event["finding"] in by_id:
                    by_id[event["finding"]]["history"].append(dict(event))
            candidates = [row for row in rows.values() if not row["history"]]
            links, warning = _project(db, snapshot, name, scope, candidates)
            if warning:
                result["carry_warning"] = warning
            for identifier, link in links.items():
                by_id[identifier]["carry"] = link
    for row in rows.values():
        if row.get("carry"):
            row["state"] = row["carry"]["state"]
            continue
        row["state"] = row["history"][-1]["state"] if row["history"] else (
            "pending" if row.get("requested") else "unreviewed")
    result["findings"] = list(rows.values()) + unmatched
    result["open_reviews"] = sum(r["state"] in OPEN for r in result["findings"])


def record(snapshot, name, payload):
    if not isinstance(payload, dict) or set(payload) - {"basis"} != {"id", "revision", "state", "note"}:
        raise ValueError("Supply a finding, revision, disposition and rationale.")
    revision, state, note = payload["revision"], payload["state"], payload["note"]
    if type(revision) is not int or revision < 0 or state not in STATES or not isinstance(payload["id"], str):
        raise ValueError("Invalid finding, revision or disposition.")
    if not isinstance(note, str) or not note.strip() or len(note) > 2000 or "\x00" in note:
        raise ValueError("Enter a rationale of 1 to 2000 characters.")
    note = note.strip()
    note.encode("utf-8")
    scope = evidence.digest([name, history.prior_identity(snapshot)])
    identifier = payload["id"]
    selected = next((r for r in _findings(snapshot, scope) if r["id"] == identifier), None)
    if not selected:
        raise StaleDecision("Finding unavailable or snapshot changed. Refresh before reviewing.")
    if state == "reopened" and not revision and not payload.get("basis"):
        raise ValueError("Only a closed decision can be reopened.")
    _check_database()
    DATABASE.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(DATABASE, timeout=2)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS decisions (
            scope TEXT, finding TEXT, revision INTEGER, state TEXT, operator TEXT,
            recorded TEXT, note TEXT, PRIMARY KEY(scope, finding, revision))""")
        last = db.execute("""SELECT revision, state FROM decisions WHERE scope=? AND finding=?
                             ORDER BY revision DESC LIMIT 1""", (scope, identifier)).fetchone()
        if revision != (last[0] if last else 0):
            raise StaleDecision("Another operator updated this finding. Refresh before reviewing.")
        effective = last[1] if last else None
        if not last:
            db.row_factory = sqlite3.Row
            links, _ = _project(db, snapshot, name, scope, [selected])
            link = links.get(identifier, {})
            if payload.get("basis") != link.get("token"):
                raise StaleDecision("Prior decision changed. Refresh before reviewing.")
            effective = link.get("state")
        if state == "reopened" and (not effective or effective in OPEN):
            raise ValueError("Only a closed decision can be reopened.")
        event = dict(finding=identifier, revision=revision + 1, state=state, operator=runner.current_user(),
                     recorded=datetime.now(timezone.utc).isoformat(), note=note)
        db.execute("""INSERT INTO decisions(scope,finding,revision,state,operator,recorded,note)
                      VALUES (:scope,:finding,:revision,:state,:operator,:recorded,:note)""",
                   dict(event, scope=scope))
    return event
