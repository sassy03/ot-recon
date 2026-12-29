# ot_recon/core/cve.py
#
# Firmware/model/evidence-aware correlation against a small local CVE
# reference database (data/cve_db.yaml). Deliberately NOT a live feed —
# keeps the tool offline-friendly and avoids depending on network access
# or an API key just to run a scan.
#
# Design principle: only assert a *confirmed* hit when we can actually
# parse and compare firmware/version strings. When a rule needs a firmware
# check but we don't have (or can't parse) the firmware string, the
# finding is downgraded to "Info" and phrased as a possibility to verify,
# rather than presented with false confidence.

import re
import time
import yaml

from ot_recon.core.paths import CVE_DB_YAML, KEV_YAML
from ot_recon.core import advisories, cve_cache, cve_evidence, nvd_client
from ot_recon.core.nvd_client import CandidatePage


def _load_db():
    try:
        with open(CVE_DB_YAML, "r") as f:
            return yaml.safe_load(f) or {}
    except FileNotFoundError:
        return {}


def _load_kev():
    try:
        with open(KEV_YAML, "r") as f:
            data = yaml.safe_load(f) or {}
            return data.get("kev") or {}
    except FileNotFoundError:
        return {}


def _kev_match(cve_ids, kev_map=None):
    """Return KEV metadata dict if any CVE id is in the offline CISA KEV catalog."""
    kmap = _load_kev() if kev_map is None else kev_map
    for cid in cve_ids:
        entry = kmap.get(str(cid).strip())
        if entry:
            return entry
    return None


def _parse_version(v):
    """Loosely extract a tuple of ints from a version-like string.
    Returns None if nothing numeric could be extracted."""

    if not v:
        return None

    nums = re.findall(r"\d+", str(v))

    if not nums:
        return None

    return tuple(int(n) for n in nums)


def _version_lt(current, threshold):
    """Return True/False if current < threshold, or None if not comparable
    (e.g. firmware string missing or non-numeric)."""

    c = _parse_version(current)
    t = _parse_version(threshold)

    if c is None or t is None:
        return None

    length = max(len(c), len(t))
    c = c + (0,) * (length - len(c))
    t = t + (0,) * (length - len(t))

    return c < t


def _version_cmp(a, b):
    """Compare two version strings (-1, 0, +1) or None if not comparable."""
    pa = _parse_version(a)
    pb = _parse_version(b)
    if pa is None or pb is None:
        return None
    length = max(len(pa), len(pb))
    pa = pa + (0,) * (length - len(pa))
    pb = pb + (0,) * (length - len(pb))
    return -1 if pa < pb else (1 if pa > pb else 0)


def _firmware_in_nvd_ranges(firmware, version_ranges):
    """Evaluate `firmware` against NVD cpeMatch version bound dicts.

    Returns:
        True  - firmware is inside at least one affected range
        False - version_ranges is non-empty, firmware is parsable, and
                firmware falls outside every affected range (patched)
        None  - firmware missing/unparsable or no version bounds provided
    """
    if not version_ranges or _parse_version(firmware) is None:
        return None

    comparable_range_seen = False
    for r in version_ranges:
        in_range = True
        checked_any = False

        if r.get("versionStartIncluding"):
            c = _version_cmp(firmware, r["versionStartIncluding"])
            if c is not None:
                checked_any = True
                if c < 0:
                    in_range = False
        if r.get("versionStartExcluding"):
            c = _version_cmp(firmware, r["versionStartExcluding"])
            if c is not None:
                checked_any = True
                if c <= 0:
                    in_range = False
        if r.get("versionEndIncluding"):
            c = _version_cmp(firmware, r["versionEndIncluding"])
            if c is not None:
                checked_any = True
                if c > 0:
                    in_range = False
        if r.get("versionEndExcluding"):
            c = _version_cmp(firmware, r["versionEndExcluding"])
            if c is not None:
                checked_any = True
                if c >= 0:
                    in_range = False

        if checked_any:
            comparable_range_seen = True
            if in_range:
                return True

    return False if comparable_range_seen else None


def _vendor_key(vendor):
    if not vendor:
        return None

    v = vendor.lower()

    if "siemens" in v:
        return "siemens"

    if "b&r" in v:
        return "br"

    if "rockwell" in v or "allen-bradley" in v or "allen bradley" in v:
        return "rockwell"

    return None


def _model_search_space(host):
    """Lower-cased blob of model + evidence strings, with Siemens catalog
    numbers expanded to their S7 family keywords. Shared with the
    applicability engine so a rule matches identically in both places."""

    model = host.get("model") or ""
    evidence = host.get("evidence", []) or []
    space = " ".join([str(model)] + [str(e) for e in evidence]).lower()

    if "6es7 5" in space or "6es75" in space or "6es7-5" in space:
        space += " s7-1500 1500"
    elif "6es7 2" in space or "6es72" in space or "6es7-2" in space:
        space += " s7-1200 1200"
    elif "6es7 3" in space or "6es73" in space or "6es7-3" in space:
        space += " s7-300 300"
    elif "6es7 4" in space or "6es74" in space or "6es7-4" in space:
        space += " s7-400 400"

    return space


def _set_status(host, which, **status):
    """Record what the CVE stage did for this host ("local" / "live"), so
    the coverage report can say 'not checked' instead of implying 'clean'."""
    host.setdefault("cve_status", {})[which] = status


def _correlate_local(host):
    """Match a fingerprinted host against the hand-curated local CVE
    reference database (data/cve_db.yaml). Always runs, regardless of
    live-lookup settings - this is the guaranteed offline baseline.

    Returns a list of finding dicts:
        {"finding": str, "severity": str, "cve": str, "advisory": str|None, ...}
    """

    db = _load_db()

    vendor_key = _vendor_key(host.get("vendor"))

    if vendor_key is None or vendor_key not in db:
        _set_status(host, "local", state="skipped",
                    reason="vendor not identified" if not host.get("vendor")
                    else "no local CVE rules for this vendor")
        return []
    
    # Vendor inferred from port numbers only (e.g. "B&R Automation
    # (unconfirmed - port signature only)"): never report a confirmed hit.
    vendor_unconfirmed = "unconfirmed" in (host.get("vendor") or "").lower()
    model = host.get("model") or ""
    firmware = host.get("firmware")
    evidence = host.get("evidence", [])
    open_ports = {
        p["port"] for p in host.get("ot_ports", []) if p["state"] == "open"
    }

    findings = []

    # Build comprehensive search space from model and all evidence strings
    model_search_space = _model_search_space(host)

    for entry in db[vendor_key]:

        match = entry.get("match", {})
        applies = True

        model_contains = match.get("model_contains")
        if model_contains:
            applies = applies and any(
                m.lower() in model_search_space for m in model_contains
            )

        requires_port = match.get("requires_port")
        if requires_port:
            applies = applies and requires_port in open_ports

        requires_evidence = match.get("requires_evidence")
        if requires_evidence:
            applies = applies and any(
                requires_evidence in e for e in evidence
            )

        # A rule with none of the above conditions is too broad to be
        # useful signal - skip it rather than firing on every host of a
        # vendor.
        if not (model_contains or requires_port or requires_evidence):
            applies = False

        if not applies:
            continue

        firmware_lt = match.get("firmware_lt")
        confirmed = True
        note = ""
        # How this finding was established (see risk.DETECTION_LEVELS):
        #   product_matched - product identified; advisory not version-gated
        #   version_matched - product AND firmware identified, firmware affected
        #   inconclusive    - product matches but firmware unknown
        detection = "product_matched"

        if firmware_lt:
            cmp_result = _version_lt(firmware, firmware_lt)

            if cmp_result is True:
                confirmed = True
                detection = "version_matched"
            elif cmp_result is False:
                continue  # firmware >= patched version, not affected
            else:
                confirmed = False
                detection = "inconclusive"
                note = (
                    f" (firmware not read or unparsable - "
                    f"verify manually if < {firmware_lt})"
                )

        if vendor_unconfirmed:
            confirmed = False
            detection = "inconclusive"
            note += " (vendor inferred from port numbers only - verify)"

        cve_ids = [entry["id"]] + entry.get("also", [])
        severity = entry["severity"] if confirmed else "Info"

        priority_map = {"Critical": "P1", "High": "P2", "Medium": "P3", "Low": "P4", "Info": "P5"}
        advisory_url = entry.get("advisory")

        if confirmed:
            if firmware_lt:
                recommendation = (
                    f"Upgrade firmware to version {firmware_lt} or newer according to "
                    f"vendor advisory ({advisory_url or 'vendor PSIRT'})."
                )
            elif advisory_url:
                recommendation = f"Review vendor security advisory ({advisory_url}) and apply recommended mitigations."
            else:
                recommendation = "Apply vendor security patch or isolate affected controller from untrusted subnets."
            likelihood = "High" if (requires_port and requires_port in open_ports) else "Medium"
        else:
            if firmware_lt:
                recommendation = (
                    f"Verify installed firmware version manually against vendor threshold (< {firmware_lt}); "
                    f"apply patch if vulnerable."
                )
            else:
                recommendation = (
                    f"Confirm this device's vendor, model and firmware, then review the advisory "
                    f"({advisory_url or 'vendor PSIRT'}) to see whether it applies."
                )
            likelihood = "Low"

        related_ports = [requires_port] if requires_port else []
        kev_entry = _kev_match(cve_ids)

        finding = {
            "finding": f"{entry['title']}{note}",
            "severity": severity,
            "cve": ", ".join(cve_ids),
            "advisory": advisory_url,
            "advisory_evidence": [advisories.local(entry)],
            "impact": entry.get("severity", "Medium"),
            "likelihood": likelihood,
            "recommendation": recommendation,
            "remediation_priority": priority_map.get(severity, "P4"),
            "related_ports": related_ports,
            "source": "local_db",
            "retrieval": "local",
            "detection": detection,
        }
        if kev_entry:
            finding["kev"] = True
            finding["kev_note"] = kev_entry.get("note") or "CISA KEV"
        findings.append(finding)

    _set_status(host, "local", state="evaluated", rules=len(db[vendor_key]),
                matched=len(findings))
    return findings


def _collect_known_cve_ids(findings):
    ids = set()
    for f in findings:
        for cid in (f.get("cve") or "").split(","):
            cid = cid.strip()
            if cid:
                ids.add(cid)
    return ids


_PRIORITY_MAP = {"Critical": "P1", "High": "P2", "Medium": "P3", "Low": "P4", "Info": "P5"}


def _normalize_nvd_query_model(model):
    """Normalize verbose hardware model strings for NVD keywordSearch while
    leaving concise family names (e.g. 'S7-1500') intact."""
    m = str(model or "").strip()
    m_lower = m.lower()
    if "6es7 5" in m_lower or "6es75" in m_lower or "6es7-5" in m_lower:
        return f"S7-1500 {m}"
    if "6es7 2" in m_lower or "6es72" in m_lower or "6es7-2" in m_lower:
        return f"S7-1200 {m}"
    if "6es7 3" in m_lower or "6es73" in m_lower or "6es7-3" in m_lower:
        return f"S7-300 {m}"
    if "6es7 4" in m_lower or "6es74" in m_lower or "6es7-4" in m_lower:
        return f"S7-400 {m}"

    # Strip noisy CIP / hardware suffixes that cause NVD keywordSearch AND-misses
    cleaned = re.sub(
        r"\b(Safety Controller|Programmable Logic Controller|Communications Adapter)\b",
        "", m, flags=re.IGNORECASE,
    )
    cleaned = re.sub(r"/[A-Z0-9]+\b", "", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned or m


def _lookup_error(exc):
    # Exception text may include request headers or credentials.
    code = getattr(getattr(exc, "response", None), "status_code", None)
    if isinstance(code, int):
        return f"HTTP {code}" + {429: " (rate limited)", 403: " (access denied)",
                                 401: " (authentication rejected)"}.get(code, "")
    if isinstance(exc, RuntimeError) and "requests" in str(exc):
        return "requests unavailable (install cve-live)"
    if "timeout" in type(exc).__name__.lower():
        return "request timed out"
    if isinstance(exc, ConnectionError) or type(exc).__name__ == "ConnectionError":
        return "connection failed (no route or service unavailable)"
    if isinstance(exc, (ValueError, TypeError, AttributeError, KeyError)):
        return "invalid response or request parameters"
    return "NVD request failed"


def _correlate_live(host, cve_config, known_cve_ids, verbose=False, *, local_findings=()):
    """Supplement local findings with a live NVD lookup, cache-first.
    Never raises - any failure (no internet, timeout, bad response, rate
    limit) is caught and treated as "no live data this run"."""

    vendor = host.get("vendor")
    model = host.get("model")

    if not model and host.get("evidence"):
        for e in host["evidence"]:
            if "S7 Module Type:" in e:
                model = e.split(":", 1)[1].strip()
                break
            elif "System Name:" in e and any(k in e for k in ("S7-", "SIMATIC", "1500", "1200")):
                model = e.split(":", 1)[1].strip()
                break
            elif "Component:" in e:
                model = e.split(":", 1)[1].strip()
                break

    vendor = (vendor or "").strip()
    model = (model or "").strip()
    if any(x.lower() in ("", "-", "unknown", "n/a") for x in (vendor, model)):
        _set_status(host, "live", state="skipped", reason="vendor/model not identified")
        return []  # nothing specific enough to search NVD for

    query_model = _normalize_nvd_query_model(model)

    ttl_days = cve_config.get("cache_ttl_days", cve_cache.DEFAULT_TTL_DAYS)
    key = (cve_config.get("api_key") or "").strip() or None
    status = {"key_configured": bool(key)}
    refreshed = cve_config.get("_refreshed")
    product = (vendor.casefold(), query_model.casefold())
    refresh = cve_config.get("refresh") and (refreshed is None or product not in refreshed)
    cache_info = {"ttl_days": ttl_days}
    status["cache"] = cache_info
    if refresh:
        cache_info["decision"] = "refresh"
        cached = None
    else:
        cached = cve_cache.get_cached(vendor, query_model, ttl_days=ttl_days, diagnostics=cache_info)
    if cached is not None:
        raw_results = cached
        status["state"] = "cache_hit"
        retrieval = "cached"
        if "fetched_at" in cache_info:
            status["retrieved_at"] = cache_info["fetched_at"]
    else:
        try:
            raw_results = nvd_client.query_nvd(
                vendor, query_model, api_key=key,
                timeout=cve_config.get("request_timeout", 30),
            )
        except Exception as exc:
            reason = _lookup_error(exc)
            if verbose:
                print(f"[-] NVD lookup failed: {reason}")
            _set_status(host, "live", state="failed", reason=reason, **status)
            return []
        status["state"] = "queried"
        retrieval = "live"
        fetched_at = time.time()
        status["retrieved_at"] = cve_cache.utc_stamp(fetched_at)
        try:
            cve_cache.set_cached(vendor, query_model, raw_results, fetched_at=fetched_at)
        except (OSError, ValueError, TypeError):
            status["cache_write_failed"] = True
        else:
            if refreshed is not None:
                refreshed.add(product)

    status.update(results=len(raw_results), duplicates=0, outside_range=0)
    if isinstance(raw_results, CandidatePage):
        status["page"] = raw_results.counts()
    findings = []
    firmware = host.get("firmware")

    for r in raw_results:
        if r["id"] in known_cve_ids:
            status["duplicates"] += 1
            for local in local_findings:
                if r["id"] in _collect_known_cve_ids([local]):
                    local["advisory_evidence"].append(advisories.nvd(r, status))
            continue  # already covered by a curated local_db entry

        fw_match = _firmware_in_nvd_ranges(firmware, r.get("version_ranges"))
        if fw_match is False:
            status["outside_range"] += 1
            continue  # firmware is outside all affected NVD cpeMatch ranges (patched)

        severity = r.get("severity") or "Medium"
        if fw_match is True:
            detection = "version_matched"
            likelihood = "High"
            suffix = f" (NVD match, firmware {firmware} in affected range)"
            recommendation = (
                f"Upgrade firmware per {r['id']} advisory and verify compensating controls."
            )
        else:
            detection = "external_unverified"
            likelihood = "Medium"
            suffix = " (NVD match, not firmware-verified)"
            recommendation = (
                f"Review NVD entry for {r['id']} and the linked advisory; "
                f"verify applicability against the installed firmware version."
            )

        kev_entry = _kev_match([r["id"]])
        finding = {
            "finding": f"{r.get('title') or r['id']}{suffix}",
            "severity": severity,
            "cve": r["id"],
            "advisory": r.get("advisory"),
            "advisory_evidence": [advisories.nvd(r, status)],
            "impact": severity,
            "likelihood": likelihood,
            "recommendation": recommendation,
            "remediation_priority": _PRIORITY_MAP.get(severity, "P4"),
            "related_ports": [],
            "candidate_basis": r.get("candidate_basis") or "unrecorded",
            "source": "nvd_live",  # Legacy provider ID, independent of cache use.
            "retrieval": retrieval,
            "detection": detection,
        }
        if kev_entry:
            finding["kev"] = True
            finding["kev_note"] = kev_entry.get("note") or "CISA KEV"
        findings.append(finding)

    _set_status(host, "live", added=len(findings), **status)
    return findings


def _correlate_chassis_modules(host, cve_config, known_cve_ids, verbose=False):
    """Correlate backplane/chassis modules (e.g., CIP Slot 1..16 cards)
    against the local CVE DB and optional live NVD lookup."""
    modules = host.get("chassis_modules") or []
    if not modules:
        return []

    vendor = host.get("vendor")
    host_model = (host.get("model") or "").strip().lower()
    ot_ports = host.get("ot_ports") or []
    live_enabled = bool(cve_config and cve_config.get("live_lookup"))
    module_findings = []
    seen_cves = set(known_cve_ids)

    for m in modules:
        mod_model = (m.get("model") or "").strip()
        if not mod_model or mod_model.lower() in ("-", "unknown", "n/a"):
            continue
        # Skip if this slot is just repeating the primary host model already correlated
        if mod_model.lower() == host_model:
            continue

        slot = m.get("slot", 0)
        mod_host = {
            "vendor": m.get("vendor") or vendor,
            "model": mod_model,
            "firmware": m.get("firmware"),
            "evidence": [f"Device Type: {m.get('device_type')}" if m.get("device_type") else ""],
            "ot_ports": ot_ports,
        }
        mod_local = _correlate_local(mod_host)
        mod_live = []
        if live_enabled:
            mod_known = seen_cves | _collect_known_cve_ids(mod_local)
            mod_live = _correlate_live(mod_host, cve_config, mod_known, verbose=verbose, local_findings=mod_local)

        host["cve_status"].setdefault("modules", []).append(
            {"slot": slot, **mod_host["cve_status"]})
        for f in mod_local + mod_live:
            f_cves = _collect_known_cve_ids([f])
            if f_cves and f_cves.issubset(seen_cves):
                continue
            seen_cves.update(f_cves)
            f["finding"] = f"[Slot {slot} - {mod_model}] {f['finding']}"
            f["slot"] = slot
            f["module"] = mod_model
            module_findings.append(f)

    return module_findings


def correlate(host, cve_config=None, verbose=False):
    """Match a fingerprinted host against the local CVE database, and -
    if cve_config enables it - supplement with a live NVD lookup.

    cve_config (optional): {"live_lookup": bool, "api_key": str|None,
    "cache_ttl_days": int, "request_timeout": int}. Local correlation
    always runs regardless; live lookup is strictly additive and fails
    silently back to local-only on any error.
    """

    host.setdefault("cve_status", {}).pop("modules", None)
    local_findings = _correlate_local(host)

    if not cve_config or not cve_config.get("live_lookup"):
        _set_status(host, "live", state="disabled")
        live_findings = []
    else:
        known_ids = _collect_known_cve_ids(local_findings)
        live_findings = _correlate_live(host, cve_config, known_ids, verbose=verbose, local_findings=local_findings)

    all_top = local_findings + live_findings
    chassis_findings = _correlate_chassis_modules(
        host, cve_config, _collect_known_cve_ids(all_top), verbose=verbose
    )

    findings = all_top + chassis_findings
    cve_evidence.annotate(host, findings)
    return findings
