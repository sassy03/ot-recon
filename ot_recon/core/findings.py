"""Read-only projections over snapshot decisions and site remediation records."""

import ipaddress
import sqlite3
from collections import defaultdict
from contextlib import closing

from . import advisories, assets, cve_evidence, dispositions, evidence, history, remediation, report_context
from .coverage import finding_for_display


def _quality(asset):
    if asset["conflicts"]:
        return "conflict"
    if asset["gaps"] or asset["coverage"] in ("limited", "partial"):
        return "incomplete"
    return "complete" if asset["coverage"] == "full" else "unknown"


def _confidence(host, item):
    detail = cve_evidence.view(host, item)
    return dict(applicability_confidence=detail["confidence"] if detail else None,
                applicability_lines=cve_evidence.lines(detail))


def _reviews(snapshot, name, warnings):
    view = dispositions.assessment(snapshot, name)
    for field in ("journal_error", "carry_warning"):
        if view.get(field):
            warnings.add(str(view[field]))
    if view["incomplete_reviews"]:
        warnings.add("Some assessment review records are incomplete.")
    rows = {(r["host"], r["index"]): r for r in view.get("findings", []) if r.get("id")}
    if len(rows) < len(view.get("findings", [])):
        warnings.add("Unmatched requests are listed separately in Assessment quality.")
    for h, host in enumerate(snapshot["hosts"]):
        for i, item in enumerate(host.get("risks") or []):
            if not isinstance(item, dict):
                warnings.add("Invalid finding records were skipped.")
                continue
            yield dict(ip=host.get("ip"), snapshot=name, technical=rows.get((h, i)),
                       completeness=_quality(view["assets"][h]), detail=finding_for_display(item),
                       advisory_lines=list(advisories.lines(item)), advisory_quality=advisories.quality(item),
                       finding=remediation.key(item), **_confidence(host, item))


def snapshot_view(snapshot, name):
    warnings = set()
    rows = list(_reviews(snapshot, name, warnings))
    return dict(rows=rows, warnings=sorted(warnings))


def _connect_reviews(rows, source, digest, warnings):
    # An archive may have been imported from another machine. A filename or
    # address alone must never bind it to a writable local review.
    path = history.HISTORY_DIR / source
    try:
        if path.name != source or not report_context.managed(path):
            raise ValueError
        snapshot = history.load_current_snapshot(path)
        if evidence.digest(snapshot) != digest and evidence.digest(history.prior_identity(snapshot)) != digest:
            raise ValueError
        by_key = defaultdict(list)
        for row in _reviews(snapshot, source, warnings):
            ip = str(ipaddress.ip_address(row["ip"]))
            by_key[ip, row["finding"]].append(row)
    except (ValueError, TypeError, KeyError, OSError, RecursionError):
        warnings.add("Some original snapshots are missing or changed. Their technical reviews are unavailable.")
        return
    for row in rows:
        matches = by_key[row["ip"], row["finding"]]
        if len(matches) == 1 and row["occurrences"] == 1:
            row.update(matches[0])
        else:
            warnings.add("Some records cannot be matched uniquely. Review individual occurrences by snapshot.")


def asset_rows(register, sources, retired):
    for finding in register["findings"]:
        obs = sources[finding["last_observed"]]
        row = dict(finding, site=register["site"], asset=register["id"], retired=retired,
                   observation=register["observation"], criticality=register["criticality"],
                   ip=obs["ip"], snapshot=obs["source"], technical=None, completeness="unknown")
        row.update(_confidence({}, row["detail"]))
        row["detail"] = finding_for_display(row["detail"])
        row["advisory_quality"] = advisories.quality(row["detail"])
        row["advisory_lines"] = list(advisories.lines(row["detail"]))
        yield row


def connect_reviews(rows, sources, warnings):
    groups = defaultdict(list)
    for row in rows:
        obs = sources[row["last_observed"]]
        groups[obs["source"], obs["digest"]].append(row)
    for (source, digest), group in groups.items():
        _connect_reviews(group, source, digest, warnings)


def site_view(site):
    if not assets.DATABASE.exists() or assets.DATABASE.is_symlink():
        raise LookupError("Registry unavailable.")
    warnings = set()
    rows = []
    instant = remediation.now()
    with closing(sqlite3.connect(assets.DATABASE.absolute().as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        if not db.execute("SELECT 1 FROM runs WHERE site=?", (site,)).fetchone():
            raise LookupError("Site unavailable.")
        sources = {}
        for obs in db.execute("""SELECT o.id,o.ip,o.asset,r.source,r.digest FROM observations o
                                 JOIN runs r ON r.id=o.run WHERE r.site=?""", (site,)):
            if obs["asset"] is None:
                warnings.add("Unlinked observations require reconciliation. Use the snapshot view for their findings.")
            sources[obs["id"]] = obs
        for asset in db.execute("SELECT id,retired FROM assets WHERE site=? ORDER BY id", (site,)):
            register = remediation.register(db, site, asset["id"], as_of=instant)
            rows.extend(asset_rows(register, sources, bool(asset["retired"])))
    connect_reviews(rows, sources, warnings)
    return dict(rows=rows, warnings=sorted(warnings))
