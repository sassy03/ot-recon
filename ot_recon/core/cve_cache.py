# ot_recon/core/cve_cache.py
#
# Persists live NVD lookup results to output/cve_cache.json, keyed by
# "vendor|model", so a scan across many hosts of the same product family
# (e.g. 40x Siemens S7-1500 on a /24) queries NVD once, not 40 times - and
# so previously-fetched results remain usable on a later offline run.

import json
from pathlib import Path
from tempfile import NamedTemporaryFile
import time

from ot_recon.core.nvd_client import CandidatePage
from ot_recon.core.paths import CVE_CACHE_JSON

DEFAULT_TTL_DAYS = 7


def _cache_key(vendor, model):
    return f"{(vendor or '').strip().lower()}|{(model or '').strip().lower()}"


def load_cache():
    try:
        with open(CVE_CACHE_JSON, "r", encoding="utf-8") as f:
            cache = json.load(f)
            return cache if isinstance(cache, dict) else {}
    except (OSError, UnicodeError, json.JSONDecodeError):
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


def get_cached(vendor, model, ttl_days=DEFAULT_TTL_DAYS, cache=None):
    """Return cached NVD results for (vendor, model) if present and not
    expired, else None. Pass an already-loaded `cache` dict to avoid
    re-reading the file per host during a scan."""

    cache = cache if cache is not None else load_cache()
    entry = cache.get(_cache_key(vendor, model))

    if not isinstance(entry, dict) or not isinstance(entry.get("fetched_at"), (int, float)):
        return None

    age_seconds = time.time() - entry.get("fetched_at", 0)
    if not 0 <= age_seconds < ttl_days * 86400:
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
    page = entry.get("page")
    if isinstance(page, dict):
        try:
            return CandidatePage(rows, page.get("received"), page.get("total"))
        except ValueError:
            pass  # Invalid optional metadata must not force a network refresh.
    return rows


def set_cached(vendor, model, results, cache=None):
    """Store results for (vendor, model). Pass an already-loaded `cache`
    dict to batch multiple updates before a single save_cache() call."""

    owns_cache = cache is None
    cache = cache if cache is not None else load_cache()

    cache[_cache_key(vendor, model)] = {
        "vendor": vendor,
        "model": model,
        "fetched_at": time.time(),
        "results": results,
        **({"page": results.counts()} if isinstance(results, CandidatePage) else {}),
    }

    if owns_cache:
        save_cache(cache)

    return cache
