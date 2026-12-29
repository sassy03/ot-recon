# ot_recon/core/cve_cache.py
#
# Persists live NVD lookup results to output/cve_cache.json, keyed by
# "vendor|model", so a scan across many hosts of the same product family
# (e.g. 40x Siemens S7-1500 on a /24) queries NVD once, not 40 times - and
# so previously-fetched results remain usable on a later offline run.

from datetime import datetime, timezone
import json
from pathlib import Path
from tempfile import NamedTemporaryFile
import time

from ot_recon.core.nvd_client import CandidatePage
from . import advisories
from ot_recon.core.paths import CVE_CACHE_JSON

DEFAULT_TTL_DAYS = 7


def _cache_key(vendor, model):
    return f"{(vendor or '').strip().lower()}|{(model or '').strip().lower()}"


def load_cache(*, diagnostics=None):
    try:
        with open(CVE_CACHE_JSON, "r", encoding="utf-8") as f:
            cache = json.load(f)
            if isinstance(cache, dict):
                return cache
    except FileNotFoundError:
        return {}
    except (OSError, UnicodeError, ValueError, RecursionError):
        pass
    if diagnostics is not None:
        diagnostics["decision"] = "unreadable"
    return {}


def save_cache(cache):
    CVE_CACHE_JSON.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=CVE_CACHE_JSON.parent,
                            delete=False) as f:
        temp = Path(f.name)
    try:
        temp.write_text(json.dumps(cache, indent=2), encoding="utf-8")
        temp.replace(CVE_CACHE_JSON)
    finally:
        temp.unlink(missing_ok=True)


def utc_stamp(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat(timespec="seconds")


def get_cached(vendor, model, ttl_days=DEFAULT_TTL_DAYS, cache=None, *, diagnostics=None):
    """Return cached NVD results for (vendor, model) if present and not
    expired, else None. Pass an already-loaded `cache` dict to avoid
    re-reading the file per host during a scan."""

    info = diagnostics if diagnostics is not None else {}
    info["decision"] = "miss"
    cache = cache if cache is not None else load_cache(diagnostics=info)
    key = _cache_key(vendor, model)
    if key not in cache:
        return None
    entry = cache[key]
    info["decision"] = "invalid"
    stamp = entry.get("fetched_at") if isinstance(entry, dict) else None
    now = time.time()
    if type(stamp) not in (int, float) or not 0 <= stamp <= now:
        return None
    age_seconds = now - stamp
    info.update(fetched_at=utc_stamp(stamp), age_seconds=int(age_seconds))
    if not age_seconds < ttl_days * 86400:
        info["decision"] = "expired"
        return None

    rows = entry.get("results")
    if not isinstance(rows, list) or not all(
        isinstance(r, dict) and isinstance(r.get("id"), str) and r["id"]
        and isinstance(r.get("title", ""), str)
        and isinstance(r.get("severity", ""), str)
        and isinstance(r.get("version_ranges", []), list)
        and all(isinstance(v, dict) and all(isinstance(b, str) for b in v.values())
                for v in r.get("version_ranges", []))
        for r in rows
    ):
        return None
    info["decision"] = "hit"
    page = entry.get("page")
    if isinstance(page, dict):
        try:
            return CandidatePage(rows, page.get("received"), page.get("total"))
        except ValueError:
            pass  # Invalid optional metadata must not force a network refresh.
    return rows


def set_cached(vendor, model, results, cache=None, *, fetched_at=None):
    """Store results for (vendor, model). Pass an already-loaded `cache`
    dict to batch multiple updates before a single save_cache() call."""

    owns_cache = cache is None
    cache = cache if cache is not None else load_cache()

    if fetched_at is not None:
        old = cache.get(_cache_key(vendor, model))
        prior = old.get("results") if isinstance(old, dict) else None
        advisories.observe(results, prior if isinstance(prior, list) else [], utc_stamp(fetched_at))

    cache[_cache_key(vendor, model)] = {
        "vendor": vendor,
        "model": model,
        "fetched_at": time.time() if fetched_at is None else fetched_at,
        "results": results,
        **({"page": results.counts()} if isinstance(results, CandidatePage) else {}),
    }

    if owns_cache:
        save_cache(cache)

    return cache
