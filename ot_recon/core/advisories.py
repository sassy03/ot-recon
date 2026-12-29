"""Frozen advisory source metadata. Neither a trust verdict nor an applicability rule."""
from datetime import date, datetime
import hashlib
import json
import re

from urllib.parse import urlsplit

from . import instants


LIMIT = 8
FIELDS = ("id", "title", "severity", "cvss_score", "advisory", "version_ranges", "cpe_criteria", "metadata")


def _text(value):
    return value.strip() if isinstance(value, str) and value.isprintable() and len(value) <= 160 else ""


def _date(value):
    if type(value) in (date, datetime):
        value = value.isoformat()
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        if len(value) == 10:
            return date.fromisoformat(value).isoformat()
        if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d)?", value):
            return None
        if not re.search(r"(?:Z|[+-]\d\d:\d\d)$", value):
            value += "Z"
        return instants.iso(instants.parse(value))
    except (ValueError, OverflowError):
        return None


def _reference(url):
    if isinstance(url, str):
        try:
            parts = urlsplit(url)
            if parts.scheme in ("https", "http") and parts.hostname and parts.username is None:
                return _text(parts.hostname)
        except ValueError:
            pass
    return ""


def metadata(source):
    """Allowlist provider fields. Preserve malformed date signals without the raw values."""
    result = {"publisher": _text(source.get("sourceIdentifier")) or _text(source.get("publisher")),
              "status": _text(source.get("vulnStatus")), "revision": _text(source.get("revision"))}
    for key, field in (("published", "published"), ("modified", "lastModified")):
        value = source.get(field)
        result[key] = _date(value)
        if value is not None and not result[key]:
            result["invalid_dates"] = True
    return result


def _digest(row):
    fields = {k: row.get(k) for k in FIELDS}
    return hashlib.sha256(json.dumps(fields, sort_keys=True, ensure_ascii=True).encode()).hexdigest()


def _history(rows):
    result = []
    if isinstance(rows, list):
        for item in rows[-LIMIT:]:
            if not isinstance(item, dict) or not re.fullmatch("[0-9a-f]{64}", _text(item.get("digest"))):
                continue
            changed = item.get("changed")
            result.append(dict(digest=item["digest"], modified=_date(item.get("modified")),
                               observed=_date(item.get("observed")),
                               changed=[k for k in FIELDS if isinstance(changed, list) and k in changed]))
    return result


def observe(rows, previous, stamp):
    """Preserve consecutive distinct observations for records retained in this product's cache."""
    old = {r["id"]: r for r in previous if isinstance(r, dict) and isinstance(r.get("id"), str)}
    for row in rows:
        prior = old.get(row["id"], {})
        history = _history(prior.get("history"))
        digest = _digest(row)
        if not history or history[-1]["digest"] != digest:
            changed = [k for k in FIELDS if prior.get(k) != row.get(k)] if history else []
            history.append(dict(digest=digest, modified=_date((row.get("metadata") or {}).get("modified")),
                                observed=stamp, changed=changed))
        row["history"] = history[-LIMIT:]


def _quality(record, as_of):
    issues = []
    published, modified = record["published"], record["modified"]
    if not record["reference_host"]:
        issues.append("missing or invalid reference")
    if record.get("invalid_dates"):
        issues.append("invalid source date")
    if not published:
        issues.append("publication unknown")
    if not modified:
        issues.append("revision date unknown")
    if published and modified and _before(modified, published):
        issues.append("revision precedes publication")
    if as_of and any(d and _before(as_of, d) for d in (published, modified)):
        issues.append("source date after observation")
    history = record["history"]
    if len(history) > 1:
        a, b = (r.get("modified") for r in history[-2:])
        if a and b and _before(b, a):
            issues.append("revision date regressed")
    return issues


def _before(a, b):
    return a[:10] < b[:10] if 10 in (len(a), len(b)) else datetime.fromisoformat(a) < datetime.fromisoformat(b)


def local(entry):
    raw = entry.get("advisory_metadata")
    raw = raw if isinstance(raw, dict) else {}
    record = metadata(raw)
    record.update(provider="local_db", id=entry["id"], reference_host=_reference(entry.get("advisory")),
                  history=[], reviewed=_date(raw.get("reviewed")))
    versions = raw.get("history")
    if isinstance(versions, list):
        for item in versions[-LIMIT:]:
            if isinstance(item, dict) and _text(item.get("revision")):
                record["history"].append(dict(revision=_text(item["revision"]), modified=_date(item.get("modified"))))
    record["issues"] = _quality(record, record["reviewed"])
    if not record["publisher"]:
        record["issues"].append("publisher unknown")
    if not record["reviewed"]:
        record["issues"].append("local review date unknown")
    return record


def nvd(row, status):
    raw = row.get("metadata")
    raw = raw if isinstance(raw, dict) else {}
    record = dict(provider="nvd", id=row["id"], publisher=_text(raw.get("publisher")),
                  status=_text(raw.get("status")), published=_date(raw.get("published")),
                  modified=_date(raw.get("modified")), invalid_dates=raw.get("invalid_dates") is True,
                  reference_host=_reference(row.get("advisory")), history=_history(row.get("history")),
                  retrieved=_date(status.get("retrieved_at")), retrieval=status["state"],
                  age_seconds=status["cache"].get("age_seconds") if status["state"] == "cache_hit" else 0)
    record["issues"] = _quality(record, record["retrieved"])
    if not record["publisher"]:
        record["issues"].append("source identifier unknown")
    if not record["status"]:
        record["issues"].append("provider status unknown")
    if not record["retrieved"]:
        record["issues"].append("retrieval time unknown")
    if not record["history"]:
        record["issues"].append("revision history unavailable")
    if record["status"].casefold() in ("rejected", "reject", "deferred", "awaiting analysis", "undergoing analysis"):
        record["issues"].append("provider status requires review")
    return record


def review_basis(finding):
    """Do not reopen a disposition for cache age, refresh time or retrieval path alone."""
    if not isinstance(finding.get("advisory_evidence"), list):
        return finding
    records = []
    for source in finding["advisory_evidence"]:
        if not isinstance(source, dict):
            continue
        record = {k: v for k, v in source.items() if k not in
                  ("age_seconds", "retrieval", "retrieved", "history", "reviewed", "issues")}
        history = _history(source.get("history"))
        if history:
            record["digest"] = history[-1]["digest"]
        records.append(record)
    result = dict(finding, advisory_evidence=records)
    if result.get("source") == "nvd_live":
        result.pop("retrieval", None)
    return result


def quality(finding):
    if not finding.get("cve"):
        return "Not applicable"
    sources = finding.get("advisory_evidence")
    if not isinstance(sources, list) or not sources:
        return "Unrecorded"
    if any(not isinstance(s, dict) or s.get("issues") != [] for s in sources):
        return "Source limitations"
    return "Metadata present"


def lines(finding):
    sources = finding.get("advisory_evidence")
    if not isinstance(sources, list):
        return
    for source in sources:
        if not isinstance(source, dict):
            continue
        local_source = source.get("provider") == "local_db"
        label = "Local rule" if local_source else "NVD record" if source.get("provider") == "nvd" else "Unknown source"
        parts = [label, _text(source.get("id")), _text(source.get("publisher")), _text(source.get("status")),
                 _text(source.get("reference_host"))]
        if _text(source.get("revision")):
            parts.append("revision " + source["revision"])
        for key in ("published", "modified", "reviewed", "retrieved"):
            if _date(source.get(key)):
                parts.append(key + " " + _date(source[key]))
        age = source.get("age_seconds")
        if source.get("retrieval") == "cache_hit" and type(age) is int:
            parts.append(f"cached, {age}s old at lookup")
        elif source.get("retrieval") == "queried":
            parts.append("live")
        yield " · ".join(filter(None, parts))
        issues = source.get("issues")
        if isinstance(issues, list) and issues:
            yield "Source limitations: " + ", ".join(filter(None, map(_text, issues[:10])))
        history = source.get("history")
        if isinstance(history, list) and history:
            yield "Declared revisions" if local_source else "Observed revisions (oldest first)"
            for item in history[-LIMIT:]:
                if isinstance(item, dict):
                    key = _text(item.get("revision")) or _text(item.get("digest"))[:12]
                    when = _date(item.get("observed"))
                    line = f"{key} · modified {_date(item.get('modified')) or 'unknown'}"
                    if when:
                        line += " · first observed " + when
                    changed = item.get("changed")
                    if isinstance(changed, list) and changed:
                        line += " · changed " + ", ".join(k for k in FIELDS if k in changed)
                    yield line
