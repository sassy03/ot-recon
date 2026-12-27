"""Authenticated management of site overrides. No user-supplied filesystem paths."""

import difflib
import sqlite3
import time
from datetime import datetime, timezone

import yaml
from flask import Blueprint, jsonify, request

from ot_recon.core import config_schema, config_store, coverage, cve_cache, engine, history

settings = Blueprint("settings", __name__, url_prefix="/api/settings")


@settings.after_request
def private(response):
    response.headers["Cache-Control"] = "private, no-store"
    return response


@settings.errorhandler(ValueError)
def invalid(exc):
    return jsonify(error=str(exc)), 409 if isinstance(exc, config_store.Conflict) else 400


@settings.errorhandler(OSError)
@settings.errorhandler(sqlite3.Error)
def unavailable(exc):
    return jsonify(error="Cannot access the configuration store."), 503


def _body():
    if request.content_length is None or request.content_length > config_schema.MAX_BYTES * 8:
        raise ValueError("Configuration request too large or missing length.")
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        raise ValueError("Expected a JSON object.")
    return body


@settings.get("/sites")
def sites():
    return jsonify(sites=config_store.sites(engine.OUTPUT_DIR))


@settings.get("/sites/<int:site>")
def get_site(site):
    return jsonify(config_store.read(engine.OUTPUT_DIR, site))


@settings.post("/preview")
def preview():
    body = _body()
    text = body.get("yaml")
    site = body.get("site")
    previous = config_store.read(engine.OUTPUT_DIR, site)["yaml"] if site is not None else ""
    if "restore" in body:
        text = config_store.read(engine.OUTPUT_DIR, site, body["restore"])["yaml"]
    if "structured" in body:
        draft = body["structured"]
        if not isinstance(draft, dict):
            raise ValueError("Expected structured fields.")
        if draft != config_schema.parse(text):
            text = yaml.safe_dump(draft, sort_keys=False, allow_unicode=True)
    _, view = config_schema.resolve(text)
    changes = difflib.unified_diff(previous.splitlines(), text.splitlines(),
                                   fromfile="Saved", tofile="Draft", lineterm="")
    return jsonify(**view, yaml=text, changes="\n".join(changes))


@settings.post("/sites")
def save():
    body = _body()
    return jsonify(config_store.save(engine.OUTPUT_DIR, name=body.get("name"), reason=body.get("reason"),
                                     site=body.get("site"), expected=body.get("expected"),
                                     restore=body.get("restore"), text=body.get("yaml")))


@settings.get("/diagnostics")
def diagnostics():
    """Use recorded evidence only. Opening Settings must not trigger an NVD query."""
    cache = cve_cache.load_cache()
    now = time.time()
    stamps = [r["fetched_at"] for r in cache.values() if isinstance(r, dict)
              and type(r.get("fetched_at")) in (int, float) and 0 < r["fetched_at"] <= now]
    result = {"cache_entries": len(cache), "cache_present": cve_cache.CVE_CACHE_JSON.is_file()}
    if stamps:
        result.update(last_cached=datetime.fromtimestamp(max(stamps), timezone.utc).isoformat(),
                      age_seconds=int(now - max(stamps)))
    for path in reversed(history.list_snapshots()[-10:]):
        if path.is_symlink():
            continue
        try:
            snap = history.load_current_snapshot(path)
            if not (snap.get("scan") or {}).get("cve_live"):
                continue
            summary = coverage.nvd_summary(snap["hosts"])
            reasons = [live["reason"] for host in snap["hosts"] for _, status in coverage._subjects(host)
                       if (live := status.get("live", {})).get("state") == "failed" and live.get("reason")]
        except (OSError, ValueError, KeyError, AttributeError, TypeError, RecursionError):
            continue
        result.update(snapshot=path.name, summary=summary, failure=reasons[-1] if reasons else None)
        break
    return jsonify(result)


def bind_site(namespace, selection):
    if namespace.command not in ("scan", "passive", "tags") or namespace.config is not None:
        raise ValueError("Choose either a managed site or a configuration file for this workflow.")
    if getattr(namespace, "force", False) or getattr(namespace, "include_self", False):
        raise ValueError("Managed jobs cannot override scope protections.")
    namespace._site_config, namespace._site_revision = config_store.pin(engine.OUTPUT_DIR, selection)
