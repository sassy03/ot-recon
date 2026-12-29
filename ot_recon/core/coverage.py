# ot_recon/core/coverage.py
#
# Answers the question every scanner report quietly dodges: "what did you
# NOT check?". A report that lists findings but not gaps invites the
# reader to treat "no findings" as "safe" - in OT that is the dangerous
# conclusion, because a host we couldn't fingerprint, a protocol we have
# no probe for, or a firmware version we couldn't read all produce
# silence rather than an error.
#
# For every host this builds:
#   checks - what was attempted and how it went
#   gaps   - plain-language statements of what could NOT be assessed
#   status - full | partial | limited | n/a   (see build_host_coverage)
#
# and for the scan as a whole, scan-level gaps/notes (UDP not scanned,
# live CVE lookup off, protocols we have no probe for, exclusions).

from collections import Counter
from datetime import datetime, timezone

from ot_recon.core.protocol_evidence import counts_text
from ot_recon.core.vendors import BR_RAW_PORTS

# Protocols for which OT-Recon sends an identification probe.
PROBED_PROTOCOLS = {"S7", "EtherNet/IP", "Modbus"}      # HTTP/B&R handled via web probes

# OT protocols detected by port/service but never actively identified.
UNPROBED_OT_PROTOCOLS = {"DNP3", "OPC UA"}


def _passive(host, ctx):
    return (ctx or {}).get("mode") == "passive" or host.get("discovery") == "passive"


def _modbus_identity(host, ctx):
    # A different service on the same IP cannot satisfy Modbus coverage.
    if _passive(host, ctx):
        return any(row.get("kind") == "observed" and
                   str(row.get("source", "")).startswith("passive:Modbus:")
                   for rows in (host.get("identity_evidence") or {}).values() for row in rows)
    return any(p.get("probe") == "native-modbus-mei" and p.get("status") == "data"
               for p in host.get("probes", []))


_PROBE_STATUS = {
    "data": ("completed", "returned identifying data"),
    "no_data": ("inconclusive", "device answered but returned no identifying data"),
    "timeout": ("failed", "timed out"),
    "error": ("failed", "probe failed"),
}


def _open(services):
    return [s for s in services if s.get("state", "open") == "open"]


def _ot_services(host):
    return [s for s in _open(host.get("services", [])) if s.get("category") == "ot"]


def s7_cpu_state(host):
    """Return the CPU state reported by SZL 0x0424, if the reply was valid.

    This is a snapshot from the last mode transition the CPU reported. It is
    not a separate live poll and not a statement about selector position.
    """
    statuses = host.get("s7_szl_status") or {}
    if statuses.get("0x0424") != "ok":
        return None
    state = host.get("s7_cpu_state")
    if state and state != "UNKNOWN":
        return state
    evidence = host.get("s7_operating_mode_transition") or {}
    mode_byte = str(evidence.get("mode_byte") or "")
    try:
        mode = int(mode_byte, 16) & 0x0F
    except ValueError:
        return None
    return {
        1: "STOP", 2: "STOP", 3: "STOP", 4: "STOP",
        5: "STARTUP", 7: "STARTUP", 8: "RUN", 10: "HOLD", 13: "DEFECT",
    }.get(mode)


def s7_protection_reply_detail(host, fallback):
    """Show a recorded error without turning refusal into a protection level."""
    diagnostic = (host.get("s7_szl_diagnostics") or {}).get("0x0232") or {}
    for key, label in (("userdata_error", "S7 userdata error"), ("return_code", "S7 return code")):
        value = diagnostic.get(key)
        if value:
            return f"{fallback} ({label} {value})"
    return fallback


def cve_source(finding):
    if finding.get("source") == "local_db":
        return "Local database"
    if finding.get("source") == "nvd_live":
        return {"live": "Live NVD", "cached": "Cached NVD"}.get(
            finding.get("retrieval"), "NVD (retrieval unrecorded)")
    return ""


def _subjects(host):
    status = host.get("cve_status") or {}
    yield "", status
    for module in status.get("modules", []):
        yield f"Slot {module['slot']} / ", module


def nvd_summary(data):
    states = Counter()
    for host in data:
        for _, subject in _subjects(host):
            live = subject.get("live", {})
            states[live.get("state", "unknown")] += 1
            if live.get("state") in ("queried", "cache_hit"):
                issue = _nvd_limitation(live)
                if issue:
                    states[issue[0]] += 1
            states["added"] += live.get("added", 0)
            states["write_errors"] += int(bool(live.get("cache_write_failed")))
    summary = (
        f"NVD outcomes by host or module: {states['queried']} live, "
        f"{states['cache_hit']} cached, {states['failed']} failed, "
        f"{states['skipped']} skipped, {states['unknown']} unrecorded, "
        f"{states['added']} new findings from NVD, {states['write_errors']} cache write errors."
    )
    if any(states[k] for k in ("partial", "unknown_total", "empty", "filtered")):
        summary += (f" Inconclusive NVD lookups by host or module: {states['partial']} partial, "
                    f"{states['unknown_total']} unknown total, {states['empty']} empty, "
                    f"{states['filtered']} fully filtered.")
    return summary


def finding_for_display(finding):
    """Preserve raw history while keeping external candidates out of patch advice."""
    if finding.get("source") != "nvd_live":
        return finding
    title = str(finding.get("finding") or finding.get("cve") or "NVD candidate")
    for suffix in (" (NVD match,", " (NVD live match,"):
        if suffix in title and title.endswith(")"):
            title = title.rsplit(suffix, 1)[0]
    return dict(finding, finding=title + " (NVD candidate)", likelihood="Unverified",
                detection="external_unverified",
                recommendation="Verify the product, installed version and configuration against "
                               "the vendor advisory before planning a change.")


def nvd_basis(finding):
    """Describe retained evidence without treating a candidate as an exact product."""
    if finding.get("source") != "nvd_live":
        return ""
    basis = {
        "cpe_tokens": "CPE token overlap",
        "description_only": "Description text only",
        "no_model_tokens": "No usable model tokens",
    }.get(str(finding.get("candidate_basis")), "Product evidence unrecorded")
    if finding.get("detection") == "version_matched":
        basis += ". A version range matched"
    return basis + ". Exact product and configuration remain unverified."


def _page_counts(live):
    page = live.get("page")
    if not isinstance(page, dict):
        return None
    received, total, retained = page.get("received"), page.get("total"), live.get("results")
    if type(received) is not int or type(retained) is not int or not 0 <= retained <= received:
        return None
    if total is not None and (type(total) is not int or total < received):
        return None
    return received, total, received - retained


def _nvd_limitation(live):
    """One reason per successful retrieval, prioritizing incomplete provider data."""
    counts = _page_counts(live)
    if not counts or counts[1] is None:
        return "unknown_total", "NVD response completeness unknown. Provider counts unavailable."
    received, total, filtered = counts
    if received < total:
        return "partial", f"Partial NVD response. Received {received} of {total} records."
    if not received:
        return "empty", "NVD returned no records for this keyword search."
    if filtered == received:
        return "filtered", f"All {received} NVD records were filtered before correlation."
    return None


def _retrieval_detail(live):
    """Use only frozen assessment metadata, including for regenerated reports."""
    cache = live.get("cache")
    if not isinstance(cache, dict):
        return ""
    labels = {"hit": "cache hit", "miss": "cache miss", "refresh": "forced refresh",
              "expired": "expired cache entry", "invalid": "invalid cache entry",
              "unreadable": "unreadable cache"}
    parts = []
    decision = cache.get("decision")
    if isinstance(decision, str) and decision in labels:
        parts.append(labels[decision])
    age = cache.get("age_seconds")
    if decision in ("hit", "expired") and type(age) is int and age >= 0:
        days, seconds = divmod(age, 86400)
        hours, seconds = divmod(seconds, 3600)
        minutes, seconds = divmod(seconds, 60)
        parts.append(f"entry age at lookup {days}d {hours:02}:{minutes:02}:{seconds:02}")
    ttl = cache.get("ttl_days")
    if type(ttl) is int and ttl >= 0:
        parts.append(f"TTL {ttl}d")
    stamp = live.get("retrieved_at")
    if live.get("state") in ("cache_hit", "queried") and isinstance(stamp, str):
        try:
            dt = datetime.fromisoformat(stamp)
            if dt.tzinfo:
                parts.append("retrieved " + dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"))
        except (ValueError, OverflowError):
            pass
    return ", ".join(parts)


def cve_lines(host):
    for prefix, subject in _subjects(host):
        local = subject.get("local", {})
        if local.get("state") == "evaluated":
            yield prefix + f"Local database: {local.get('matched', 0)} matched"
        elif local:
            yield prefix + f"Local database skipped: {local.get('reason', 'unknown')}"
        live = subject.get("live", {})
        state = live.get("state")
        if state in ("cache_hit", "queried"):
            label = "Cached NVD" if state == "cache_hit" else "Live NVD"
            retained = live.get("results")
            line = f"{label}: {retained} candidates" if type(retained) is int else f"{label}: candidate count unavailable"
            if "added" in live:
                line += (f", {live['added']} added, {live.get('duplicates', 0)} duplicates, "
                         f"{live.get('outside_range', 0)} outside firmware range")
            if state == "queried" and "key_configured" in live:
                line += " (API key configured)" if live["key_configured"] else " (anonymous)"
            if live.get("cache_write_failed"):
                line += " (cache write failed)"
            yield prefix + line
            counts = _page_counts(live)
            if counts:
                received, total, filtered = counts
                detail = f"{received} records received, {filtered} filtered before correlation"
                if total is None:
                    detail += ". Provider total unrecorded."
                elif total > received:
                    detail += f". Partial response, {total} records reported by provider."
                yield prefix + "NVD response: " + detail
            elif retained == 0:
                yield prefix + "NVD response count unrecorded. Cannot distinguish empty from filtered results."
            if retained == 0:
                yield prefix + "No retained candidates. This does not establish absence of applicable advisories."
        elif state in ("failed", "skipped"):
            yield prefix + f"Live NVD {state}: {live.get('reason', 'unknown')}"
        elif state == "disabled":
            yield prefix + "NVD disabled"
        detail = _retrieval_detail(live)
        if detail:
            yield prefix + "NVD retrieval: " + detail


def build_host_coverage(host, scan_ctx=None):
    """Return {"status", "checks", "gaps"} for one host.

    status:
      n/a      no OT services on this host - OT checks don't apply
      limited  OT services present but nothing authoritative was learned
               (no probe returned data, vendor unknown)
      partial  assessed, but with one or more gaps listed
      full     assessed with no gaps
    """

    checks, gaps = [], []
    ot_services = _ot_services(host)
    ot_protocols = sorted({s.get("protocol") for s in ot_services if s.get("protocol")})
    findings = host.get("risks", [])
    vendor = host.get("vendor")
    open_ports = {s["port"] for s in _open(host.get("services", []))} or {
        p["port"] for p in _open(host.get("ot_ports", []))
    }

    captured = _passive(host, scan_ctx)
    count = len(_open(host.get("services", [])) or _open(host.get("ot_ports", [])))
    checks.append({
        "check": "Passive service observation" if captured else "Service enumeration",
        "status": "completed",
        "detail": f"{count} inferred service(s) in capture" if captured else f"{count} open service(s) found",
    })

    for protocol, entry in (host.get("protocol_evidence") or {}).items():
        counts = entry["counts"]
        if protocol == "SNMP" and any(row.get("source") == "import:snmp-monitor"
                                      for row in entry.get("observations", [])):
            checks.append({"check": "SNMP monitoring import", "status": "completed",
                           "detail": "Historical IP match only. Current identity and access remain unverified."})
            continue
        uncertain = not counts["observed"] or any(counts[k] for k in
                                                   ("conflicting", "overflow", "incomplete", "unsupported"))
        detail = counts_text(counts)
        checks.append({"check": f"{protocol} identity evidence",
                       "status": "inconclusive" if uncertain else "completed", "detail": detail})
        if uncertain:
            gaps.append(f"{protocol} identity evidence requires review ({detail}).")

    # --- fingerprint probes ---------------------------------------------------
    probes = host.get("probes", [])
    probe_data = False
    for p in probes:
        status, detail = _PROBE_STATUS.get(p.get("status"), ("failed", "unknown outcome"))
        if p.get("status") == "data":
            probe_data = True
        if p.get("error"):
            detail = f"{detail}: {p['error']}"
        checks.append({"check": f"Fingerprint probe: {p['probe']}", "status": status, "detail": detail})
        if status != "completed":
            gaps.append(f"{p['probe']} probe {detail} - device identity from this probe is unconfirmed.")

    # --- identification -------------------------------------------------------
    confirmed_vendor = bool(vendor) and "unconfirmed" not in vendor

    if ot_services and not vendor:
        gaps.append(
            f"OT service(s) present ({', '.join(ot_protocols)}) but the device could not be "
            f"fingerprinted - vendor and model are unknown, so vendor-specific checks did not run."
        )
    elif vendor and not confirmed_vendor:
        gaps.append("Vendor inferred from port numbers only - not confirmed by any probe response.")

    inconclusive = [f for f in findings if f.get("detection") == "inconclusive"]
    if vendor and not host.get("firmware"):
        if inconclusive:
            gaps.append(
                f"Firmware version could not be read - {len(inconclusive)} vulnerability check(s) "
                f"are inconclusive and need manual verification."
            )
        checks.append({"check": "Firmware identification", "status": "inconclusive",
                       "detail": "firmware version not read"})
    elif host.get("firmware"):
        checks.append({"check": "Firmware identification", "status": "completed",
                       "detail": f"firmware {host['firmware']}"})

    # An S7 identity reply does not establish live operating state or protection.
    szl_status = host.get("s7_szl_status")
    if szl_status is not None or ("S7" in ot_protocols and "siemens" in str(vendor or "").lower()):
        szl_status = szl_status or {}
        transition = host.get("s7_operating_mode_transition") or {}
        label = (transition.get("requested_mode") or {}).get("label")
        if label:
            checks.append({"check": "S7 operating-mode transition", "status": "completed",
                           "detail": f"{label} (requested mode in SZL 0x0424)"})
        elif "0x0424" in szl_status:
            detail = str(szl_status["0x0424"]).replace("_", " ")
            checks.append({"check": "S7 operating-mode transition", "status": "inconclusive",
                           "detail": f"No recognized mode (SZL 0x0424: {detail})"})
            gaps.append("S7 operating-mode transition was inconclusive.")
        state = s7_cpu_state(host)
        if state:
            checks.append({"check": "CPU operating state", "status": "completed",
                           "detail": f"{state} (reported in SZL 0x0424)"})
        else:
            detail = str(szl_status.get("0x0424") or "not attempted").replace("_", " ")
            checks.append({"check": "CPU operating state", "status": "not_assessed",
                           "detail": f"No recognized mode (SZL 0x0424: {detail})"})
            gaps.append(f"S7 CPU operating state was not established (SZL 0x0424: {detail}).")
        if "0x0232" in szl_status:
            reported = host.get("s7_current_protection") or {}
            if reported.get("status") == "reported":
                label = host.get("protection_level") or f"sch_rel={reported['raw_code']}"
                checks.append({"check": "S7 reported protection code", "status": "completed",
                               "detail": f"{label} (SZL 0x0232/0x0004; not a permission test)"})
            else:
                detail = "zero/indeterminate code" if reported else str(szl_status["0x0232"]).replace("_", " ")
                detail = s7_protection_reply_detail(host, detail)
                checks.append({"check": "S7 reported protection code", "status": "inconclusive",
                               "detail": f"SZL 0x0232/0x0004: {detail}"})
                gaps.append(f"S7 protection code not established (SZL 0x0232/0x0004: {detail}).")
            gaps.append("S7 configured access rights and effective permissions were not verified.")
        elif host.get("protection_level") is None:
            detail = str(szl_status.get("0x0132") or "not attempted").replace("_", " ")
            checks.append({"check": "S7 access protection", "status": "not_assessed",
                           "detail": f"No verified protection value (SZL 0x0132: {detail})"})
            gaps.append(f"S7 access protection was not assessed (SZL 0x0132: {detail}).")

    if "Modbus" in ot_protocols:
        identified = _modbus_identity(host, scan_ctx)
        method = "captured reply" if captured else "native probe"
        detail = f"Identity evidence from {method}" if identified else "No identifying reply recorded"
        checks.append({"check": "Modbus device identification",
                       "status": "completed" if identified else "inconclusive", "detail": detail})
        if not identified:
            gaps.append(f"Modbus detected without device identification evidence from a {method}.")

    for proto in ot_protocols:
        if captured and proto in UNPROBED_OT_PROTOCOLS:
            gaps.append(f"{proto} traffic alone does not establish device identity.")
        elif proto in UNPROBED_OT_PROTOCOLS:
            gaps.append(
                f"{proto} detected, but OT-Recon has no read-only identification probe for it - "
                f"device identity and configuration were not verified."
            )

    br_raw = sorted(open_ports & BR_RAW_PORTS)
    if br_raw:
        gaps.append(
            f"B&R engineering port(s) {', '.join(map(str, br_raw))} identified by port number only; "
            f"the proprietary protocol was not probed (no public specification)."
        )

    # --- classification -------------------------------------------------------
    if ot_services and host.get("type") not in (None, "Unknown") and not host.get("evidence_based"):
        gaps.append("Device type inferred from protocol heuristics, not confirmed by probe evidence.")

    # --- CVE stages -----------------------------------------------------------
    cve_status = host.get("cve_status", {})
    local = cve_status.get("local")
    if local:
        if local.get("state") == "evaluated":
            checks.append({"check": "CVE correlation (local database)", "status": "completed",
                           "detail": f"{local.get('rules', 0)} rule(s) evaluated, {local.get('matched', 0)} matched"})
        elif ot_services:
            gaps.append(f"Local CVE correlation did not run for this host: {local.get('reason', 'skipped')}.")
            checks.append({"check": "CVE correlation (local database)", "status": "skipped",
                           "detail": local.get("reason", "skipped")})

    for prefix, subject in _subjects(host):
        live = subject.get("live", {})
        state = live.get("state")
        if state in ("queried", "cache_hit"):
            label = "cached NVD" if state == "cache_hit" else "live NVD"
            counts = _page_counts(live)
            issue = _nvd_limitation(live)
            if issue:
                gaps.append(prefix + issue[1])
            detail = f"{live.get('results', 'unknown')} candidate(s)"
            if counts:
                total = f" of {counts[1]}" if counts[1] is not None else ""
                detail += f", {counts[0]}{total} received, {counts[2]} filtered"
            if "added" in live:
                detail += (f", {live['added']} added, {live.get('duplicates', 0)} duplicates, "
                           f"{live.get('outside_range', 0)} outside firmware range")
            provenance = _retrieval_detail(live)
            if provenance:
                detail += " / " + provenance
            checks.append({"check": prefix + f"CVE correlation ({label})",
                           "status": "inconclusive" if issue else "completed",
                           "detail": detail})
            if live.get("cache_write_failed"):
                gaps.append(prefix + "NVD cache write failed. Live results were retained.")
        elif state == "failed":
            gaps.append(prefix + f"Live NVD lookup failed ({live.get('reason', 'unknown')}).")
            checks.append({"check": prefix + "CVE correlation (live NVD)", "status": "failed",
                           "detail": " / ".join(filter(None, [live.get("reason", ""), _retrieval_detail(live)]))})
        elif state == "skipped" and ot_services:
            gaps.append(prefix + f"Live NVD lookup skipped: {live.get('reason', 'insufficient identification')}.")

    for field in sorted(host.get("identity_conflicts") or {}):
        gaps.append(f"Conflicting {field} observations. Verify identity before relying on the selected value.")
        checks.append({"check": f"Identity consistency: {field}", "status": "inconclusive",
                       "detail": "Multiple observed values"})

    # --- overall status -------------------------------------------------------
    # An imported IP match cannot establish present-day OT coverage.
    device_evidence = set(host.get("protocol_evidence") or {}) - {"SNMP"}
    if (host.get("identity_conflicts") or device_evidence) and not ot_services and not vendor:
        status = "limited"
    elif not ot_services and not vendor:
        status = "n/a"
    elif not probe_data and not confirmed_vendor:
        status = "limited"
    elif gaps:
        status = "partial"
    else:
        status = "full"

    return {"status": status, "checks": checks, "gaps": gaps}


def build_scan_coverage(data, scan_ctx):
    """Scan-wide gaps (things the operator should know weren't covered)
    and neutral notes (context that isn't a deficiency)."""

    gaps, notes = [], []
    quality = (scan_ctx.get("passive") or {}).get("quality") or {}
    gaps.extend(f"Capture quality: {warning}" for warning in quality.get("warnings", []))

    inventory = scan_ctx.get("snmp_inventory")
    if inventory:
        notes.append(f"SNMP monitoring export matched {inventory['matched_hosts']} host(s) by IP "
                     f"from {inventory['records']} record(s). Verify observation times and address reuse. "
                     "These records do not establish current SNMP access.")
    if scan_ctx.get("mode") == "passive":
        notes.append("Passive service observations depend on capture visibility. No device probes were sent.")
    elif not scan_ctx.get("udp_scanned"):
        gaps.append(
            "UDP was not scanned: EtherNet/IP implicit I/O (2222) and SNMP (161) over UDP were not "
            "assessed. Re-run with --udp (requires root) to cover them."
        )

    if not scan_ctx.get("cve_live"):
        gaps.append(
            "Live NVD lookup was off: vulnerability data comes only from the curated local database, "
            "so recently published CVEs may be missing. Enable with --cve-live."
        )

    if scan_ctx.get("cve_live"):
        notes.append(nvd_summary(data))

    proto_hosts = Counter()
    for h in data:
        for proto in {s.get("protocol") for s in _ot_services(h)}:
            if proto == "Modbus" and not _modbus_identity(h, scan_ctx):
                proto_hosts[proto] += 1
            elif proto in UNPROBED_OT_PROTOCOLS:
                proto_hosts[proto] += 1
    for proto, n in sorted(proto_hosts.items()):
        gaps.append(f"{proto} found on {n} host(s) without protocol-specific identification evidence.")

    failed = sum(1 for h in data for p in h.get("probes", []) if p.get("status") in ("timeout", "error"))
    if failed:
        gaps.append(f"{failed} fingerprint probe(s) timed out or errored - see per-host coverage.")

    profile = (scan_ctx.get("profile") or {}).get("name")
    if profile == "safe" and scan_ctx.get("mode") != "passive":
        notes.append(
            "Scanned with the 'safe' profile: polite timing and minimal service-detection probing. "
            "This lowers risk to fragile devices at the cost of speed and some detail."
        )
    notes.append(
        "Only non-intrusive checks were performed: no exploits, no authentication attempts, "
        "no configuration changes, no write operations."
    )

    excluded = scan_ctx.get("excluded") or []
    if excluded:
        notes.append(f"Excluded from scanning by policy: {', '.join(excluded)}.")

    result = {"gaps": gaps, "notes": notes}
    totals = {}
    for host in data:
        for protocol, entry in (host.get("protocol_evidence") or {}).items():
            totals.setdefault(protocol, Counter()).update(entry["counts"])
    if totals:
        result["protocol_counts"] = {k: dict(v) for k, v in totals.items()}
        for protocol, counts in sorted(totals.items()):
            notes.append(f"{protocol} identity evidence across hosts: {counts_text(counts)}.")
    return result


def annotate(data, scan_ctx):
    """Attach host["coverage"] to every host and scan_ctx["coverage"] with
    scan-level gaps plus per-status host counts. Returns data."""

    counts = Counter()
    for host in data:
        host["coverage"] = build_host_coverage(host, scan_ctx)
        counts[host["coverage"]["status"]] += 1

    scan_cov = build_scan_coverage(data, scan_ctx)
    scan_cov["host_status_counts"] = {
        s: counts.get(s, 0) for s in ("full", "partial", "limited", "n/a")
    }
    scan_ctx["coverage"] = scan_cov
    return data
