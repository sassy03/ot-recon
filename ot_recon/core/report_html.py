# ot_recon/core/report_html.py
#
# Self-contained HTML assessment report: one file, inline CSS, no scripts,
# no external assets - safe to email, archive, or open on an air-gapped
# machine. Built from the pipeline's host dicts plus the scan context
# (profile, scope, coverage) so the report can say not just what was found
# but how, with what confidence, and what was NOT assessed.
#
# SECURITY: much of what is rendered is controlled by the devices that were
# scanned (vendor strings, HTTP titles, system names, raw probe output) -
# i.e. by whoever could put a device on the network. Every dynamic value
# goes through _e() (HTML-escaping), URLs are limited to http(s), and the
# page contains no JavaScript, so a hostile banner cannot attack the person
# opening the report.

import html
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from ot_recon.core import advisories, applicability, assurance, components, cve_evidence, dispositions, iec62443, quality, storage
from ot_recon.core.coverage import cve_lines, cve_source, finding_for_display, nvd_basis
from ot_recon.core.identity import source_label
from ot_recon.core.report_style import CSS
from ot_recon.core.protocol_evidence import counts_text, describe
from ot_recon import __version__
from ot_recon.core.drift import evidence_notes
from ot_recon.core.coverage import s7_cpu_state, s7_protection_reply_detail
from ot_recon.core.risk import (
    BANDS, SCORE_MODEL, DETECTION_LEVELS, SEVERITY_ORDER, SEVERITY_WEIGHTS, ASSET_MULTIPLIERS,
)
from ot_recon.core.protocols.s7 import is_remote_programmable

SEV_CLASS = {
    "Critical": "sev-critical", "High": "sev-high", "Medium": "sev-medium",
    "Low": "sev-low", "Info": "sev-info",
}
COVERAGE_CLASS = {"full": "cov-full", "partial": "cov-partial", "limited": "cov-limited", "n/a": "cov-na"}
COVERAGE_LABEL = {
    "full": "Full", "partial": "Partial", "limited": "Limited", "n/a": "No OT services",
}
PROBE_CLASS = {"data": "cov-full", "no_data": "cov-partial", "timeout": "cov-limited", "error": "cov-limited"}

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def _e(value):
    """HTML-escape any value (None -> empty string)."""
    return html.escape("" if value is None else str(value), quote=True)


def _component_table(host):
    inventory = components.inventory(host)
    if not inventory:
        return ""
    out = ["<details><summary>Component inventory</summary>"]
    if inventory["unresolved"]:
        out.append('<p class="gap">Unresolved: ' + _e(", ".join(inventory["unresolved"])) + "</p>")
    if inventory["truncated"]:
        out.append('<p class="gap">Component evidence truncated. Verify before comparing versions.</p>')
    if inventory["items"]:
        out.append('<table class="data"><tr><th>Kind</th><th>Component</th><th>Reported values</th>'
                   '<th>Disputed fields</th><th>Sources</th></tr>')
        for item in inventory["items"]:
            out.append("<tr>" + "".join(f"<td>{_e(v)}</td>" for v in components.describe(item)) + "</tr>")
        out.append("</table><details><summary>Attribute evidence</summary><pre>" +
                   _e(json.dumps(inventory["items"], indent=2)) + "</pre></details>")
    return "".join(out) + "</details>"


def _safe_url(url):
    """Only plain http(s) links are ever rendered as links - never
    javascript:, data:, etc. from advisory fields."""
    url = (url or "").strip()
    return url if re.match(r"^https?://", url, re.IGNORECASE) else None


def _link(url, label=None):
    safe = _safe_url(url)
    if not safe:
        return _e(label or url)
    return f'<a href="{_e(safe)}" rel="noopener noreferrer">{_e(label or safe)}</a>'


def _cve_links(cve_field):
    """'CVE-2019-10943, CVE-2019-10944' -> links to NVD; anything else
    (e.g. a vendor advisory id like SA25P002) stays plain escaped text."""
    parts = []
    for item in str(cve_field or "").split(","):
        item = item.strip()
        if not item:
            continue
        if _CVE_RE.match(item):
            parts.append(_link(f"https://nvd.nist.gov/vuln/detail/{item}", item))
        else:
            parts.append(_e(item))
    return ", ".join(parts)


def _anchor(ip):
    return "host-" + re.sub(r"[^A-Za-z0-9]+", "-", str(ip)).strip("-")


def _badge(text, css):
    return f'<span class="badge {css}">{_e(text)}</span>'


def _sev_badge(sev):
    return _badge(sev, SEV_CLASS.get(sev, "sev-info"))


def _host_order(h):
    return -(h.get("risk_score") or 0), str(h.get("ip"))


def _sorted_hosts(data):
    return sorted(data, key=_host_order)


def _is_ot_relevant(host):
    return bool(
        host.get("risks")
        or host.get("vendor")
        or any(s.get("category") == "ot" for s in host.get("services", []))
    )


def _top_finding(host):
    risks = host.get("risks", [])
    if not risks:
        return None
    explanation = host.get("score_explanation") or {}
    if explanation.get("model") == SCORE_MODEL:
        return next((risks[i] for i in explanation.get("drivers", [])
                     if type(i) is int and 0 <= i < len(risks)), None)
    return min(risks, key=lambda f: SEVERITY_ORDER.index(f["severity"])
               if f.get("severity") in SEVERITY_ORDER else 99)


def _purdue_level(device_type):
    """Map classified device type to Purdue Model (ISA-95) operational hierarchy."""
    dt = str(device_type or "").lower()
    if "safety" in dt or "guardlogix" in dt or "safedesigner" in dt:
        return "L1: Safety / SIS", "purdue-l1-safety"
    if "plc" in dt or "programmable logic" in dt or "controller" in dt:
        return "L1: Basic Control (PLC)", "purdue-l1"
    if "adapter" in dt or "discrete" in dt or "drive" in dt or "field" in dt:
        return "L1: Field Device / I/O", "purdue-l1"
    if "hmi" in dt or "panelview" in dt or "simatic hmi" in dt or "screen" in dt or "human-machine" in dt:
        return "L2: Supervisory (HMI)", "purdue-l2"
    if "server" in dt or "scada" in dt or "historian" in dt or "workstation" in dt or "industrial server" in dt:
        return "L3: Operations Infrastructure", "purdue-l3"
    return "Unclassified / IT Host", "purdue-na"


def _compute_iec62443_matrix(data, scan_ctx=None):
    """Compatibility view for callers of the earlier HTML helper."""
    return iec62443.assess(data, scan_ctx)["requirements"]


# --------------------------------------------------------------------------
# Sections
# --------------------------------------------------------------------------

def _severity_counts(data):
    counts = Counter()
    for h in data:
        for f in h.get("risks", []):
            counts[f.get("severity")] += 1
    return counts


def _posture(counts):
    if counts["Critical"]:
        return "Critical exposure identified", "sev-critical"
    if counts["High"]:
        return "High-risk exposure identified", "sev-high"
    if counts["Medium"]:
        return "Moderate exposure identified", "sev-medium"
    if counts["Low"]:
        return "Low-severity issues only", "sev-low"
    return "No findings among the checks that could be performed - see Coverage", "sev-info"


def _render_executive_header(ctx, target, snapshot_timestamp, data=(), *, generated=None):
    now = datetime.now().astimezone()
    generated = generated or now.strftime("%Y-%m-%d %H:%M") + f" ({now.strftime('%Z') or now.strftime('%z')})"
    title = "OT / ICS Cybersecurity Assessment Report"
    device = data[0] if len(data) == 1 else {}
    profile = (ctx.get("profile") or {}).get("name")
    acquisition = ("Scan profile", str(profile).capitalize() if profile else None)
    if ctx.get("mode") == "passive":
        acquisition = ("Acquisition", "Passive")
    items = [
        ("Target scope", target),
        ("Operator", ctx.get("operator")),
        acquisition,
        ("Assessment finished", ctx["finished"]) if ctx.get("finished") else ("Snapshot", snapshot_timestamp),
    ]
    out = ['<header class="exec-header">', f'<div class="kicker">{title}</div>']
    if device:
        out.append(f'<h1>{_e(device.get("model") or device.get("ip") or "Asset assessment")}</h1>')
        subtitle = [device.get("vendor"), device.get("type"), "Firmware " + str(device.get("firmware") or "unknown")]
    else:
        out.append('<h1>Network assessment</h1>')
        subtitle = ["Asset inventory", "Exposure review", "Evidence coverage"]
    out.append('<div class="exec-sub">' + " &middot; ".join(_e(v) for v in subtitle if v) + '</div>')
    out.append('<div class="exec-meta-grid">')
    for label, value in items:
        out.append(f'<div><span class="exec-meta-label">{label}</span>'
                   f'<span class="exec-meta-val">{_e(value or "Not recorded")}</span></div>')
    out.append(f'</div></header><div class="stamp">Report generated {_e(generated)}</div>')
    return "".join(out)


def _render_nav_bar(segmentation=False, show_changes=True, controllers=False):
    links = [("exec", "Executive Summary"), ("methodology", "Scope & methods"),
             ("inventory", "Asset inventory"), ("evidence", "Evidence & reviews"),
             ("iec62443", "IEC 62443 evidence")]
    if controllers:
        links.insert(1, ("controllers", "Controller identity"))
    if segmentation:
        links.append(("segmentation", "Zones & conduits"))
    links.extend([("remediation", "Remediation plan"), ("coverage", "Coverage & limits"),
                  ("hosts", "Host findings"), ("changes", "Change review"), ("appendix", "Definitions")])
    out = ['<nav class="report-nav" aria-label="Report sections"><div class="nav-brand">'
           '<span class="mark" aria-hidden="true"></span>OT-RECON</div><div class="nav-links">']
    numbering = {"exec": "01", "methodology": "02", "inventory": "03", "remediation": "04",
                 "coverage": "05", "hosts": "06", "changes": "07", "appendix": "A"}
    for key, label in links:
        if key == "changes" and not show_changes:
            continue
        index = numbering.get(key, "+")
        out.append(f'<a href="#section-{key}"><span>{index}</span>{_e(label)}</a>')
    return "".join(out) + '</div><div class="nav-foot">Industrial security<br>Assessment report</div></nav>'


def _overview(metrics, counts):
    out = ['<div class="metrics">']
    for number, label in metrics:
        out.append(f'<div class="metric"><div class="tile-n">{_e(number)}</div>'
                   f'<div class="tile-l">{_e(label)}</div></div>')
    out.append('</div>')
    total = sum(counts.values())
    if total:
        bands = [(name, css, counts[name]) for name, css in SEV_CLASS.items()]
        other = total - sum(n for _, _, n in bands)
        if other:
            bands.append(("Unrated", "sev-info", other))
        out.append('<div class="spectrum"><div class="spectrum-title">Findings by severity</div>'
                   '<div class="sev-bar-container" aria-hidden="true">')
        for _, css, n in bands:
            if n:
                out.append(f'<div class="sev-bar-seg {css}" style="flex:{n}"></div>')
        out.append('</div><div class="legend">')
        for label, css, n in bands:
            out.append(f'<span><i class="{css}"></i>{label} <b>{n}</b></span>')
        out.append('</div></div>')
    return "".join(out)


def _driver_card(host, driver):
    basis = driver.get("detection")
    explanation = {
        "product_matched": "Product match without a firmware check. Verify version scope and feature configuration.",
        "version_matched": "Firmware match. Verify the advisory prerequisites for this installation.",
        "observed": "Observed during this assessment. Confirm whether the exposure is expected in this zone.",
    }.get(basis, "Check the recorded evidence and applicability conditions.")
    gap = ((host.get("coverage") or {}).get("gaps") or [None])[0]
    warning = f'<p class="gap"><b>Coverage gap</b> &middot; {_e(gap)}</p>' if gap else ""
    return (
        '<div class="driver"><h3>Host triage score driver</h3>'
        f'<strong>{_e(driver.get("finding"))}</strong>'
        f'<p>{_e(explanation)}</p>{warning}'
        f'<a href="#{_anchor(host.get("ip"))}">Inspect host evidence</a> &nbsp; '
        '<a href="#section-remediation">Review actions</a> &nbsp; '
        '<a href="#section-coverage">Check coverage</a></div>'
    )


def _section_summary(data, ctx, review=None):
    counts = _severity_counts(data)
    counts.update(f.get("severity") for f in ctx.get("segmentation_findings") or [])
    label, css = _posture(counts)
    classified = sum(1 for h in data if h.get("type") not in (None, "", "Unknown"))
    cov = (ctx.get("coverage") or {}).get("host_status_counts")
    gap_hosts = (cov.get("partial", 0) + cov.get("limited", 0)) if cov else None

    out = ['<h2 id="section-exec">1. Executive Summary</h2>',
           f'<div class="posture {css}">{_e(label)}</div>']

    violations = (ctx.get("segmentation") or {}).get("violations") or len(
        (ctx.get("assurance") or {}).get("violations") or [])
    if sum(counts.values()) and not any(counts[s] for s in SEVERITY_ORDER if s != "Info"):
        out[1] = '<div class="posture sev-info">Informational or unrated findings</div>'
    if not data and not sum(counts.values()):
        out[1] = '<div class="posture">Insufficient evidence. No assets recorded.</div>'
    if violations and not sum(counts.values()):
        out[1] = '<div class="posture sev-high">Review recorded segmentation violations</div>'
    if violations:
        out.append(f'<p class="gap"><a href="#section-iec62443">FR 5</a> &middot; '
                   f'{_e(violations)} site policy violation(s). Host scores exclude segmentation.</p>')
    current = [h for h in data if (h.get("score_explanation") or {}).get("model") == SCORE_MODEL]
    if current:
        if sum(counts.values()):
            out[1] = f'<div class="posture {css}">Highest reported finding severity: ' + _e(
                next((s for s in SEVERITY_ORDER if counts[s]), "unknown")) + '</div>'
        out.append('<p>Host triage uses the highest eligible severity band. Finding totals include '
                   'items awaiting verification. A zero score can reflect missing evidence.</p>')
        pending = [h for h in current if h["score_explanation"].get("review_count")]
        if pending:
            out.append('<h3>Original review requests outside host scores</h3><ul>')
            for host in pending:
                summary = host["score_explanation"]
                out.append(f'<li><a href="#{_anchor(host["ip"])}">{_e(host["ip"])}</a> &middot; '
                           f'{_e(summary["review_count"])} pending, highest {_e(summary.get("review_peak"))}</li>')
            out.append("</ul>")
    coverage = (data[0].get("coverage") or {}).get("status") if len(data) == 1 else None
    metrics = [(len(data), "Hosts discovered"), (classified, "Classified hosts"),
               (sum(counts.values()), "Reported findings"),
               (COVERAGE_LABEL[coverage], "Host coverage") if coverage in COVERAGE_LABEL else
               (gap_hosts if gap_hosts is not None else "Unknown", "Hosts with gaps")]
    single = len(data) == len(current) == 1
    if single:
        host = current[0]
        score = host.get("risk_score")
        metrics = [(f"{score}/100" if score is not None else "Unknown", "Host triage"),
                   (sum(counts.values()), "Reported findings"),
                   (host["score_explanation"].get("review_count", "Unknown"), "Original review requests"),
                   (COVERAGE_LABEL.get(coverage, "Unknown"), "Host coverage")]
    out.append(_overview(metrics, counts))
    if review is not None:
        out.append(_review_summary(review))
    driver = _top_finding(current[0]) if single else None
    if driver:
        out.append(_driver_card(current[0], driver))

    # Purdue Model Distribution
    levels = Counter()
    for h in data:
        p_name, _ = _purdue_level(h.get("type"))
        levels[p_name] += 1

    out.append('<details><summary>Purdue Model Asset Hierarchy &middot; inferred from device type</summary>')
    out.append('<div class="purdue-grid">')
    purdue_cards = [
        ("Level 1: Basic Control & Field", "PLCs, Safety Systems, Remote I/O",
         levels["L1: Basic Control (PLC)"] + levels["L1: Safety / SIS"] + levels["L1: Field Device / I/O"], "purdue-l1"),
        ("Level 2: Supervisory Control", "Operator panels and HMIs",
         levels["L2: Supervisory (HMI)"], "purdue-l2"),
        ("Level 3: Operations Infrastructure", "Historians, Industrial Servers",
         levels["L3: Operations Infrastructure"], "purdue-l3"),
        ("Unclassified hosts", "No level assigned",
         levels["Unclassified / IT Host"], "purdue-na"),
    ]
    for p_title, p_desc, p_count, p_css in purdue_cards:
        out.append(
            f'<div class="purdue-card">'
            f'<div class="purdue-card-header {p_css}">{_e(p_title)}</div>'
            f'<div class="purdue-card-val">{_e(p_count)} <span style="font-size:12px;font-weight:400;color:#64748b">asset(s)</span></div>'
            f'<div class="purdue-card-desc">{_e(p_desc)}</div>'
            f'</div>'
        )
    out.append('</div></details>')

    if gap_hosts and not (driver and (current[0].get("coverage") or {}).get("gaps")):
        out.append(
            f'<div class="callout"><b>Read this with the Coverage section.</b> {gap_hosts} host(s) were only '
            f'partially or minimally assessed. For those hosts, <b>no finding does not mean no vulnerability</b> '
            f'&mdash; it may mean the check could not run.</div>'
        )
    elif cov is None:
        out.append('<div class="note">Coverage information was not recorded for this report.</div>')

    if current and len(current) != len(data):
        out.append('<p class="gap">Multiple score models. Ranking shows host-triage-v1 only.</p>')
    ranked = [h for h in _sorted_hosts(current or data) if (h.get("risk_score") or 0) > 0][:5]
    if ranked and not single:
        out.append('<h3>Highest host triage scores before segmentation</h3><table class="data"><tr><th>Host</th><th>Type</th>'
                   '<th>Vendor / Model</th><th>Score</th><th>Top finding</th></tr>')
        for h in ranked:
            top = _top_finding(h)
            out.append(
                f'<tr><td><a href="#{_anchor(h["ip"])}">{_e(h["ip"])}</a></td><td>{_e(h.get("type"))}</td>'
                f'<td>{_e(" ".join(x for x in (h.get("vendor"), h.get("model")) if x) or "-")}</td>'
                f'<td>{_e(h.get("risk_score"))}/100</td>'
                f'<td>{_sev_badge(top["severity"]) if top else ""} {_e(top["finding"][:140]) if top else "-"}</td></tr>'
            )
        out.append("</table>")
    return "".join(out)


_CONTROLLER_TYPES = {"plc", "safety plc", "pac", "rtu", "controller", "safety controller",
                     "programmable logic controller", "programmable automation controller",
                     "remote terminal unit"}
_COMPONENT_KINDS = {"cpu": "CPU", "bootloader": "Bootloader", "runtime": "Runtime",
                    "module": "Module", "hardware": "Hardware", "software": "Software", "service": "Service"}


def _controller_record(host, items):
    def classified(value):
        return str(value or "").strip().casefold() in _CONTROLLER_TYPES

    return (classified(host.get("type")) or classified(host.get("device_type"))
            or any(item["kind"] == "cpu" or
                   (item["kind"] == "module" and classified(item["fields"].get("device_type")))
                   for item in items))


def _component_order(item):
    slot = re.fullmatch(r"slot\.([0-9]+)", item["id"])
    return (list(_COMPONENT_KINDS).index(item["kind"]), int(slot[1]) if slot else -1, item["id"])


def _component_summary(inventory):
    items = inventory.get("items", [])
    out = []
    if inventory.get("truncated"):
        out.append('<p class="gap">Component evidence truncated. This list is incomplete.</p>')
    if inventory.get("unresolved"):
        out.append('<p class="gap">Unresolved: ' + _e(", ".join(inventory["unresolved"])) + '</p>')
    if not items:
        return "".join(out) + '<p class="muted">No component records available.</p>'
    out.append('<table class="data component-summary"><tr><th>Component</th><th>Identity</th>'
               '<th>Revision / version</th><th>Sources</th></tr>')
    for item in sorted(items, key=_component_order):
        kind, key = item["kind"], item["id"]
        label = _COMPONENT_KINDS[kind]
        if kind == "module" and re.fullmatch(r"slot\.[0-9]+", key):
            label = "Slot " + key[5:]
        elif (kind, key) == ("hardware", "endpoint"):
            label = "Endpoint"
        identity, versions = [], []
        for field in components.FIELDS:
            values = item["conflicts"].get(field)
            value = item["fields"].get(field)
            if not values and not value:
                continue
            group = versions if field in ("firmware", "version", "hardware_revision", "build") else identity
            caption = field.replace("_", " ").capitalize()
            if values:
                group.append(f'<span class="gap">{caption} conflict: {_e(" / ".join(values))}</span>')
            else:
                group.append(f'<span class="muted">{caption}</span> {_e(value)}')
        sources = sorted({row["source"] for row in item["sources"]})
        out.append(f'<tr><td><b>{_e(label)}</b><br><code>{_e(key)}</code></td>'
                   f'<td>{"<br>".join(identity) or "&mdash;"}</td>'
                   f'<td>{"<br>".join(versions) or "&mdash;"}</td>'
                   f'<td class="small">{_e(", ".join(sources))}</td></tr>')
    out.append('</table>')
    return "".join(out)


def _controller_facts(host, asset):
    facts = [("Coverage", COVERAGE_LABEL.get(asset["coverage"], "Unknown"))]
    for field, label in (("zone", "Zone"), ("component_name", "Component name"), ("mlfb", "MLFB"),
                         ("s7_memory_card_serial_number", "Memory card serial"),
                         ("rockwell_keyswitch", "Keyswitch"), ("cip_device_state", "Device state"),
                         ("protection_level", "Reported protection")):
        value = "Disputed" if field in asset["conflicts"] else host.get(field)
        if value is not None and value != "":
            facts.append((label, value))
    statuses = host.get("s7_szl_status") or {}
    if statuses or host.get("keyswitch_mode"):
        if "0x0424" in statuses:
            state = "Disputed" if "s7_cpu_state" in asset["conflicts"] else s7_cpu_state(host)
            facts.append(("CPU state at last reported transition", state or "Not established"))
        selector = "Disputed" if "keyswitch_mode" in asset["conflicts"] else host.get("keyswitch_mode")
        facts.append(("Physical selector", selector or "Not assessed"))
        status = statuses.get("0x0232")
        if status and status != "ok":
            facts.append(("Protection reply", s7_protection_reply_detail(host, str(status).replace("_", " "))))
    return facts


def _controller_card(host, asset, inventory, index):
    ip = asset["ip"]
    kind = asset["type"] or "Unknown"
    classification = "Inferred" if host.get("evidence_based") is False else (
        "Evidence based" if host.get("evidence_based") is True else "Recorded")
    method = str(host.get("detection_method") or "").replace("_", " ")
    confidence = host.get("confidence")
    details = [classification, method, f"Confidence: {confidence}" if confidence else ""]
    out = [f'<article id="controller-{index}" class="controller"><div class="controller-head">'
           f'<div><h3>{_e(ip)} &middot; {_e(kind)}</h3>'
           f'<span class="small">{" &middot; ".join(_e(v) for v in details if v)}</span></div>'
           f'<a href="#{_anchor(ip)}">Host evidence &rarr;</a></div>',
           '<dl class="identity-grid">']
    for field, label in (("vendor", "Vendor"), ("model", "Endpoint model"), ("firmware", "Endpoint firmware"),
                         ("serial_number", "Serial number"), ("mac", "MAC address")):
        attr = asset["attributes"][field]
        state = attr["state"]
        value = attr["value"] or "Unknown"
        if state == "conflict":
            value = "Disputed"
        sources = sorted({str(row["source"]) for row in attr["evidence"] if row["source"]})
        provenance = " &middot; ".join(_e(v) for v in [state.capitalize(), *sources])
        out.append(f'<div><dt>{label}</dt><dd>{_e(value)}</dd>'
                   f'<dd class="identity-{_e(state)}">{provenance}</dd></div>')
    out.append('</dl>')
    if asset["conflicts"]:
        out.append('<p class="gap"><b>Review conflicting evidence</b> &middot; '
                   + _e(", ".join(asset["conflicts"])) + '</p>')

    out.append('<dl class="controller-facts">')
    for label, value in _controller_facts(host, asset):
        out.append(f'<div><dt>{label}</dt><dd>{_e(value)}</dd></div>')
    out.append('</dl>')
    out.append(_component_summary(inventory))
    out.append('</article>')
    return "".join(out)


def _section_controllers(data, review):
    records = []
    for index, host in enumerate(data):
        inventory = components.inventory(host) or {}
        if _controller_record(host, inventory.get("items", [])):
            records.append((host, review["assets"][index], inventory, index))
    if not records:
        return ""
    records.sort(key=lambda record: _host_order(record[0]))
    out = ['<h2 id="section-controllers">Controller identity &amp; components</h2>',
           '<p class="small">Endpoint values describe the network identity. CPU, runtime and slot versions '
           'belong to their respective components. Only recorded observations are shown.</p>']
    if len(records) > 1:
        out.append('<div class="controller-index">')
        for _, asset, _, index in records:
            out.append(f'<a href="#controller-{index}">{_e(asset["ip"])}</a>')
        out.append('</div>')
    out.extend(_controller_card(*record) for record in records)
    return "".join(out)


def _section_methodology(ctx):
    out = ['<h2 id="section-methodology">2. Scope &amp; Methodology</h2>']

    if not ctx:
        out.append('<div class="note">Scan metadata was not recorded for this report (the snapshot was created '
                   'by an older version of OT-Recon), so scope, profile and coverage details are unavailable.</div>')
    else:
        if ctx.get("assessment"):
            inputs = {"assessment": ctx["assessment"], "capture": ctx.get("capture_digest")}
            out.append("<details><summary>Assessment fingerprints (SHA-256)</summary><pre>"
                       + _e(json.dumps(inputs, indent=2)) + "</pre></details>")
        prof = ctx.get("profile") or {}
        ps = prof.get("settings") or {}
        scope = ctx.get("scope") or {}
        if ctx.get("mode") == "passive":
            rows = [
                ("Capture file", ctx.get("target")),
                ("Allowed scope (policy)", ", ".join(scope.get("allowed") or []) or "none configured"),
                ("TCP ports observed", ctx.get("tcp_ports")),
                ("UDP ports observed", ctx.get("udp_ports")),
                ("NVD enrichment setting", "enabled" if ctx.get("cve_live") else "disabled"),
                ("Analysis started / finished", f'{ctx.get("started")} / {ctx.get("finished")}'),
                ("Operator", ctx.get("operator")),
                ("OT-Recon", ctx.get("tool_version")),
            ]
        else:
            rows = [
                ("Target", ctx.get("target")),
                ("Addresses in scope", scope.get("address_count")),
                ("Allowed scope (policy)", ", ".join(scope.get("allowed") or []) or "none configured"),
                ("Guardrails overridden", "; ".join(scope.get("overridden") or []) or "none"),
                ("Excluded from scan", (", ".join(ctx.get("excluded") or []) or "no do-not-scan entries")
                 + ("; this machine itself" if ctx.get("exclude_self") else "")),
                ("Scan profile", f'{prof.get("name", "?")} - {prof.get("description", "")}'),
                ("Timing / pacing", f'TCP {ps.get("tcp_timing")}, UDP {ps.get("udp_timing")}, '
                                    f'delay {ps.get("scan_delay") or "default"}, retries {ps.get("max_retries") if ps.get("max_retries") is not None else "default"}'),
                ("Fingerprint workers / timeout", f'{ps.get("workers")} / {ps.get("nmap_script_timeout")}s'),
                ("TCP ports scanned", ctx.get("tcp_ports")),
                ("UDP scanned", f'yes ({ctx.get("udp_ports")})' if ctx.get("udp_scanned") else "no"),
                ("NVD enrichment setting", "enabled" if ctx.get("cve_live") else "disabled (local database only)"),
                ("Deep OT inspection", "enabled (CIP backplane, S7comm keyswitch/SZL, Modbus MEI)" if ctx.get("deep_inspection") else "disabled (standard fingerprinting)"),
                ("Started / finished (as recorded)", f'{ctx.get("started")} / {ctx.get("finished")}'),
                ("Operator", ctx.get("operator")),
                ("OT-Recon / Nmap", f'{ctx.get("tool_version")} / {ctx.get("nmap_version") or "unknown"}'),
                ("Commands executed", ctx.get("commands_run")),
                ("Audit log", ctx.get("audit_log") or "not recorded"),
            ]
        out.append('<table class="data kv">' + "".join(
            f'<tr><td>{_e(k)}</td><td>{_e(v)}</td></tr>' for k, v in rows) + '</table>')

    if (ctx or {}).get("mode") == "passive":
        mode = "Capture analysis with NVD enabled" if ctx.get("cve_live") else "Offline capture analysis"
        out.append(f"<h3>What was done</h3><p>{mode}. Device identity and "
                   "service observations depend on traffic visible at the capture point. "
                   "No active device probes were sent.</p>")
        return "".join(out)

    if (ctx or {}).get("synthetic"):
        out.append("<p>Synthetic demonstration. No device assessment was performed.</p>")
        return "".join(out)
    out.append(
        '<h3>Assessment methods</h3><ul>'
        '<li>See the recorded scope and per-asset evidence for methods actually used. '
        'Configured checks may have been skipped, incomplete or unavailable.</li>'
        '<li>Evidence-based device classification and rule-based exposure assessment.</li>'
        '<li>Correlation of identified products and firmware against known vulnerabilities (curated local '
        'database, plus NVD when enabled).</li></ul>'
        '<h3>What was deliberately <i>not</i> done</h3><ul>'
        '<li>No exploitation, no proof-of-concept or crash-inducing tests.</li>'
        '<li>No authentication attempts or credential guessing.</li>'
        '<li>No configuration changes and no write operations to any device.</li></ul>'
    )
    return "".join(out)


def _section_inventory(data):
    out = ['<h2 id="section-inventory">3. Asset Inventory</h2>']
    if not data:
        return out[0] + '<p class="muted">No hosts were discovered.</p>'

    show_zone = any(h.get("zone") for h in data)
    out.append('<table class="data"><tr><th>Host</th>'
               + ('<th>Zone</th>' if show_zone else '')
               + '<th>Purdue Level</th><th>Type</th><th>Vendor</th><th>Model</th><th>Firmware</th>'
               '<th>Services</th><th>Finding severity / host triage</th><th>Coverage</th></tr>')
    for h in _sorted_hosts(data):
        protos = list(dict.fromkeys(
            p["protocol"] for p in h.get("ot_ports", [])
            if p.get("state", "open") == "open" and p.get("protocol")))
        sev = h.get("risk_severity")
        risk = (_sev_badge(sev) + f' {_e(h.get("risk_score"))}') if sev and sev != "None" else '<span class="muted">none</span>'
        if any(f.get("source") == "segmentation" for f in h.get("risks", [])):
            risk += ' <a href="#section-iec62443">Review FR 5</a>'
        cstat = (h.get("coverage") or {}).get("status")
        cov = _badge(COVERAGE_LABEL[cstat], COVERAGE_CLASS[cstat]) if cstat in COVERAGE_LABEL else '<span class="muted">not recorded</span>'
        p_label, p_css = _purdue_level(h.get("type"))
        out.append(
            f'<tr><td><a href="#{_anchor(h["ip"])}">{_e(h.get("ip"))}</a></td>'
            + (f'<td>{_e(h.get("zone") or "-")}</td>' if show_zone else '')
            + f'<td>{_badge(p_label, p_css)}</td>'
            f'<td>{_e(h.get("type"))}</td>'
            f'<td>{_e(h.get("vendor") or "-")}</td><td>{_e(h.get("model") or "-")}</td>'
            f'<td>{_e(h.get("firmware") or "-")}</td><td>{_e(", ".join(protos) or "-")}</td>'
            f'<td>{risk}</td><td>{cov}</td></tr>'
        )
    out.append("</table>")
    return "".join(out)


def _decision_label(state):
    return str(state).replace("_", " ").capitalize()


def _decision_badge(row):
    state = row["state"]
    css = "cov-partial" if state in dispositions.OPEN else "det"
    return _badge(_decision_label(state), css)


def _decision_origin(row):
    carry = row.get("carry")
    if not carry:
        return "Local decision" if row["history"] else "Assessment"
    if carry["reasons"] and carry["source"]["state"] != row["state"]:
        return "Reopened by evidence"
    return "Carried forward"


def _review_summary(review):
    rows = review.get("findings")
    n = review["conflicted_hosts"]
    text = [f'{n} {"host" if n == 1 else "hosts"} with conflicts']
    if rows is not None:
        total = review["open_reviews"]
        text.extend([f'{total} open {"review" if total == 1 else "reviews"}',
                     f'{sum(r["state"] == "reopened" for r in rows)} reopened'])
    else:
        text.append("Operator decisions unavailable")
    if review.get("carry_warning") or review["incomplete_reviews"]:
        text.append("Review data incomplete")
    return ('<div class="review-strip"><a href="#section-evidence">Evidence &amp; reviews</a>'
            '<span>' + ' &middot; '.join(text) + '</span></div>')


def _decision_detail(row):
    carry = row.get("carry")
    out = []
    if carry:
        source = carry["source"]
        out.append(f'<b>{_decision_origin(row)}</b> &middot; {_e(source["snapshot"])}'
                   f'<br>Previous decision: {_e(_decision_label(source["state"]))}')
        if carry["reasons"]:
            out.append('<ul class="gap">' + "".join(f'<li>{_e(r)}</li>' for r in carry["reasons"]) + '</ul>')
        event = source
    else:
        event = row["history"][-1] if row["history"] else None
    if event:
        out.append(f'<div class="small">{_e(event["operator"])} &middot; {_e(event["recorded"])}</div>'
                   f'<div class="review-note">{_e(event["note"])}</div>')
        if len(row["history"]) > 1:
            out.append('<details><summary>Earlier local decisions</summary>')
            for prior in row["history"][:-1]:
                out.append(f'<p>{_e(_decision_label(prior["state"]))} &middot; {_e(prior["operator"])} '
                           f'&middot; {_e(prior["recorded"])}</p><div class="review-note">{_e(prior["note"])}</div>')
            out.append('</details>')
    elif not row.get("id"):
        out.append("Unmatched review request")
    else:
        out.append("Awaiting verification")
    return "".join(out)


def _section_evidence(review):
    labels = {"vendor": "Vendor", "model": "Model", "firmware": "Firmware",
              "serial_number": "Serial number", "mac": "MAC"}
    out = ['<h2 id="section-evidence">Evidence completeness &amp; operator reviews</h2>',
           '<p>Each attribute counts every host once. Recorded values lack matching provenance. '
           'Missing fields can reflect protocol or capture limits.</p>',
           '<table class="data"><tr><th>Attribute</th>']
    out.extend(f'<th>{state.capitalize()}</th>' for state in quality.STATES)
    out.append('</tr>')
    for field, counts in review["matrix"].items():
        out.append(f'<tr><td>{labels[field]}</td>')
        out.extend(f'<td>{counts[state]}</td>' for state in quality.STATES)
        out.append('</tr>')
    out.append('</table>')
    if review["assets"]:
        out.append('<details><summary>Evidence by host</summary><table class="data"><tr><th>Host</th>'
                   '<th>Coverage</th><th>Identity evidence</th><th>Conflicts and gaps</th></tr>')
        for asset in review["assets"]:
            attrs = [f'{labels[k]} &middot; {_e(v["state"])}' for k, v in asset["attributes"].items()]
            issues = [_e(k) + " / " + _e(" vs ".join(v)) for k, v in asset["conflicts"].items()]
            issues.extend(_e(gap) for gap in asset["gaps"])
            out.append(f'<tr><td><a href="#{_anchor(asset["ip"])}">{_e(asset["ip"])}</a></td>'
                       f'<td>{_e(asset["coverage"])}</td><td>{"<br>".join(attrs)}</td>'
                       f'<td>{"<br>".join(issues) or "None recorded"}</td></tr>')
        out.append('</table></details>')
    out.append('<h3>Operator reviews at export</h3>'
               '<p class="small">Original scoring requests and current decisions are separate. '
               'Decisions do not change scores, suppress findings or verify remediation.</p>')
    if not review["scan_coverage_recorded"]:
        out.append('<p class="gap">Scan-wide coverage was not recorded.</p>')
    if review["incomplete_reviews"]:
        out.append(f'<p class="gap">Missing or incomplete scoring review data for '
                   f'{review["incomplete_reviews"]} host(s). Request counts may be incomplete.</p>')
    for warning in ("journal_error", "carry_warning"):
        if review.get(warning):
            out.append(f'<p class="callout">{_e(review[warning])}</p>')
    if "findings" not in review:
        return "".join(out)
    rows = review["findings"]
    counts = Counter(_decision_origin(row) for row in rows)
    out.append(f'<p>Original requests <b>{review["pending"]}</b> &middot; '
               f'Open reviews <b>{review["open_reviews"]}</b> &middot; '
               f'Local decisions <b>{counts["Local decision"]}</b> &middot; '
               f'Carried forward <b>{counts["Carried forward"]}</b> &middot; '
               f'Automatic reopenings <b>{counts["Reopened by evidence"]}</b></p>')
    tracked = [row for row in rows if row["state"] != "unreviewed"]
    if len(tracked) < len(rows):
        out.append(f'<p class="small">Findings without a review request or decision: {len(rows) - len(tracked)}</p>')
    if tracked:
        out.append('<table class="data decisions"><tr><th>Host</th><th>Finding / review basis</th>'
                   '<th>Current state</th><th>Decision and evidence</th></tr>')
        for row in sorted(tracked, key=lambda r: (r["state"] != "reopened", r["state"] not in dispositions.OPEN)):
            title = _e(row.get("finding") or row["rule"] or "Unidentified finding")
            if row.get("id"):
                title = f'<a href="#finding-{_e(row["id"])}">{title}</a>'
            if row.get("slot"):
                title += " / Slot " + _e(row["slot"])
            if row.get("cve"):
                title += "<br>" + _e(row["cve"])
            anchor = f' id="review-{_e(row["id"])}"' if row.get("id") else ""
            out.append(f'<tr{anchor}><td>{_e(row["ip"])}</td><td>{title}'
                       f'<div class="small">{_e(row.get("reason"))}</div></td>'
                       f'<td>{_decision_badge(row)}</td><td>{_decision_detail(row)}</td></tr>')
        out.append('</table>')
    return "".join(out)


def _section_iec62443(data, scan_ctx=None):
    assessment = iec62443.assess(data, scan_ctx)
    known = {h.get("ip") for h in data}
    out = [
        '<h2 id="section-iec62443">IEC 62443 Evidence and Control Alignment</h2>',
        '<p>These observations guide review of the seven foundational requirements. '
        'They do not establish conformity, certification or an achieved security level. '
        'Supporting evidence applies only to the observations listed. Missing evidence remains unknown.</p>',
    ]
    for limit in assessment["limitations"]:
        out.append(f'<p class="gap">{_e(limit)}</p>')
    out.append('<table class="data alignment"><thead><tr><th>Review topic</th><th>Evidence status</th>'
               '<th>Observations and sources</th><th>Manual verification</th></tr></thead><tbody>')
    for row in assessment["requirements"]:
        style = "adverse" if row["status"] == iec62443.ADVERSE else ""
        out.append(f'<tr><td><b>{row["id"]}</b><br>{_e(row["name"])}</td>'
                   f'<td class="{style}">{_e(row["status"])}</td><td>')
        items = row["evidence"]
        if not items:
            out.append("Requires site records." if row["status"] == iec62443.MANUAL
                       else "No qualifying observation recorded.")
        else:
            out.append("<ul>")
            for index, item in enumerate(items):
                if index == 3:
                    out.append(f'</ul><details><summary>Show {len(items)-3} more</summary><ul>')
                ip = item["ip"]
                label = _e(ip or "Assessment")
                if ip and ip in known:
                    label = f'<a href="#{_anchor(ip)}">{label}</a>'
                out.append(f'<li>{label} &middot; <code>{_e(item["source"])}</code><br>'
                           f'{_e(item["detail"])}</li>')
            out.append("</ul>")
            if len(items) > 3:
                out.append("</details>")
        out.append(f'</td><td>{_e(row["recommendation"])}</td></tr>')
    return "".join(out) + "</tbody></table>"


def _section_segmentation(ctx):
    review = ctx.get("assurance") or {}
    seg = ctx.get("segmentation")
    if not seg:
        return ""

    out = [
        '<h2 id="section-segmentation">Zones &amp; Conduits (IEC 62443-3-2)</h2>',
        '<p class="muted">Passive evidence covers observed traffic. Active evidence covers '
        'scanner reachability only. Zero violations cannot establish effective enforcement.</p>',
        '<table class="data">'
        '<tr><th>Zones</th><th>Unzoned hosts</th><th>Declared conduits</th>'
        f'<th>{"Cross-zone flows" if "crossings" in review else "Flows checked"}</th><th>Violations</th></tr>'
        f'<tr><td>{_e(", ".join(f"{n} ({c})" for n, c in seg.get("zones", {}).items()) or "-")}</td>'
        f'<td>{_e(seg.get("unzoned", 0))}</td>'
        f'<td>{_e(seg.get("conduits_declared", 0))}</td>'
        f'<td>{_e(review.get("crossings", seg.get("flows_checked", 0)))}</td>'
        f'<td>{_badge(str(seg.get("violations", 0)), "sev-critical" if seg.get("violations") else "sev-info")}</td></tr>'
        '</table>',
    ]

    if review:
        out.append(f'<p>Revision <code>{_e(review["revision"])}</code> / {_e(review["basis"])}</p>')
        out.append('<table class="data"><tr><th>From</th><th>To</th><th>Ports</th><th>Evidence</th></tr>')
        for row in review["conduits"]:
            cells = (row["from"], row["to"], row["ports"] or "any", row["status"])
            out.append("<tr>" + "".join(f"<td>{_e(c)}</td>" for c in cells) + "</tr>")
        out.append("</table>")
        if review["violations"] or review["exceptions"]:
            out.append("<details><summary>Violation IDs and exception decisions</summary><pre>"
                       + _e(json.dumps({k: review[k] for k in ("violations", "exceptions")}, indent=2))
                       + "</pre></details>")
    for note in ctx.get("segmentation_notes", []):
        out.append(f'<p class="gap small">{_e(note)}</p>')

    return "".join(out)


def _remediation_groups(data):
    groups = {}
    for h in data:
        for original in h.get("risks", []):
            f = finding_for_display(original)
            prio = f.get("remediation_priority") or "P4"
            g = groups.setdefault((prio, f.get("finding"), f.get("cve"), f.get("detection")), {
                "priority": prio, "finding": f.get("finding"), "severity": f.get("severity"),
                "recommendation": f.get("recommendation"), "detection": f.get("detection"),
                "cve": f.get("cve"), "hosts": [],
            })
            g["hosts"].append(h.get("ip"))
    return sorted(groups.values(), key=lambda g: (g["priority"], -len(g["hosts"]), str(g["finding"])))


def _section_remediation(data):
    out = ['<h2 id="section-remediation">4. Remediation Plan</h2>']
    groups = _remediation_groups(data)
    if not groups:
        return out[0] + '<p class="muted">No findings to remediate.</p>'

    out.append('<p class="muted small">Ordered by priority (P1 = address first), then by number of affected hosts. '
               'Priorities express relative order only &mdash; set timelines to suit your change windows and '
               'operational constraints; on a live control network, schedule changes with the plant.</p>')
    out.append('<table class="data"><tr><th>Priority</th><th>Finding</th><th>Hosts</th><th>Recommended action</th></tr>')
    for g in groups:
        out.append(
            f'<tr><td><b>{_e(g["priority"])}</b><br>{_sev_badge(g["severity"])}</td>'
            f'<td>{_e(g["finding"])}'
            f'{"<br><span class=small>" + _cve_links(g["cve"]) + "</span>" if g["cve"] else ""}'
            f'<br>{_badge(g["detection"], "det") if g["detection"] else ""}</td>'
            f'<td>{_e(", ".join(sorted(set(map(str, g["hosts"])))))}</td>'
            f'<td>{_e(g["recommendation"] or "-")}</td></tr>'
        )
    out.append("</table>")
    return "".join(out)


def _section_coverage(data, ctx):
    out = ['<h2 id="section-coverage">5. Coverage &amp; Limitations</h2>',
           '<p>A report that lists only what was found invites the conclusion that everything else is fine. '
           'This section states what could <b>not</b> be assessed.</p>']

    quality = ((ctx or {}).get("passive") or {}).get("quality")
    if quality:
        rows = [
            ("Format", quality.get("format")),
            ("Sections / interfaces", f"{quality.get('sections')} / {quality.get('interfaces')}"),
            ("Records / decoded / skipped",
             f"{quality.get('records')} / {quality.get('decoded')} / {quality.get('skipped_records')}"),
            ("First timestamp (UTC)", quality.get("first_seen") or "Unknown"),
            ("Last timestamp (UTC)", quality.get("last_seen") or "Unknown"),
            ("Other blocks skipped", quality.get("skipped_blocks", 0)),
        ]
        out.append('<h3>Capture quality</h3><table class="data kv">' + "".join(
            f'<tr><td>{_e(label)}</td><td>{_e(value)}</td></tr>' for label, value in rows) + '</table>')

    if (ctx or {}).get("mode") == "passive":
        recorded = (ctx.get("passive") or {}).get("communications")
        if recorded is None:
            out.append('<p>Directional communication evidence unavailable for this assessment.</p>')
        else:
            flows = recorded["flows"]
            out.append(f'<p><b>Recorded communications</b> · {len(flows)} directional service rows '
                       f'across {_e(recorded["packets"])} selected packets. Counts are separated by capture '
                       'section and interface. Destination ports alone cannot confirm a protocol, '
                       'an established session or a physical connection.</p>')

    scov = (ctx or {}).get("coverage")
    if scov is None:
        out.append('<div class="note">Coverage details were not recorded for this report.</div>')
    else:
        counts = scov.get("host_status_counts", {})
        out.append('<p>' + " &nbsp; ".join(
            f'{_badge(COVERAGE_LABEL[k], COVERAGE_CLASS[k])} {_e(counts.get(k, 0))}'
            for k in ("full", "partial", "limited", "n/a")) + '</p>')
        if scov.get("gaps"):
            out.append("<h3>Scan-wide gaps</h3><ul>" + "".join(
                f'<li class="gap">{_e(g)}</li>' for g in scov["gaps"]) + "</ul>")
        if scov.get("notes"):
            out.append("<h3>Notes</h3><ul>" + "".join(f"<li>{_e(n)}</li>" for n in scov["notes"]) + "</ul>")

    gap_hosts = [h for h in _sorted_hosts(data) if (h.get("coverage") or {}).get("gaps")]
    if gap_hosts:
        out.append("<h3>Per-host gaps</h3>")
        for h in gap_hosts:
            out.append(f'<p><a href="#{_anchor(h["ip"])}"><b>{_e(h["ip"])}</b></a> '
                       f'{_badge(COVERAGE_LABEL[h["coverage"]["status"]], COVERAGE_CLASS[h["coverage"]["status"]])}</p><ul>'
                       + "".join(f'<li class="gap">{_e(g)}</li>' for g in h["coverage"]["gaps"]) + "</ul>")

    out.append(
        '<h3>Detection confidence</h3><p class="small muted">Each finding states how it was established:</p><table class="data">'
        + "".join(f'<tr><td>{_badge(k, "det")}</td><td>{_e(v)}</td></tr>' for k, v in DETECTION_LEVELS.items())
        + "</table>")
    return "".join(out)


def _render_finding(f, row=None, host=None):
    detail = cve_evidence.view(host or {}, f)
    basis = nvd_basis(f)
    f = finding_for_display(f)
    sev = f.get("severity", "Info")
    kev_badge = ' ' + _badge("CISA KEV", "sev-critical") if f.get("kev") else ""
    anchor = f' id="finding-{_e(row["id"])}"' if row else ""
    out = [f'<div class="finding {SEV_CLASS.get(sev, "sev-info")}-b"{anchor}>'
           f'{_sev_badge(sev)} {_badge(f.get("remediation_priority") or "-", "det")} '
           f'{_badge(f.get("detection") or "-", "det")}{kev_badge} <b>{_e(f.get("finding"))}</b>']
    if row and row["state"] != "unreviewed":
        out.append(f'<div class="small">Review at export &middot; {_decision_badge(row)} '
                   f'<a href="#review-{_e(row["id"])}">{_decision_origin(row)}</a></div>')
    if basis:
        out.append(f'<p class="gap">{_e(basis)}</p>')
    if f.get("impact") or f.get("likelihood"):
        out.append(f'<div class="small muted">Impact: {_e(f.get("impact") or "-")} &middot; '
                   f'Likelihood: {_e(f.get("likelihood") or "-")}'
                   f'{" &middot; Related ports: " + _e(", ".join(map(str, f["related_ports"]))) if f.get("related_ports") else ""}</div>')
    if f.get("recommendation"):
        out.append(f'<div><b>Action:</b> {_e(f["recommendation"])}</div>')
    refs = []
    if cve_source(f):
        refs.append(_e(cve_source(f)))
    if f.get("cve"):
        refs.append(_cve_links(f["cve"]))
    if _safe_url(f.get("advisory")):
        refs.append(_link(f["advisory"], "advisory"))
    if refs:
        out.append(f'<div class="small">Reference: {" &middot; ".join(refs)}</div>')
    if detail:
        out.append('<div class="small">' + "<br>".join(_e(line) for line in cve_evidence.lines(detail)) + "</div>")
    sources = list(advisories.lines(f))
    if sources:
        out.append('<div class="small"><b>Advisory evidence</b>' +
                   "".join(f"<div>{_e(line)}</div>" for line in sources) + "</div>")
    out.append("</div>")
    return "".join(out)


def _render_visual_chassis(h):
    chassis = h.get("chassis_modules")
    if not chassis:
        return ""

    out = [
        '<div class="rack-enclosure">',
        '<div class="rack-header">',
        f'<span><b>Modular Chassis Rack:</b> {_e(h.get("model", "Chassis Adapter"))} ({_e(h.get("ip"))})</span>',
        f'<span>{len(chassis)} Module(s) Enumerated</span>',
        '</div>',
        '<p class="small">Only enumerated modules are shown. Slot occupancy elsewhere and module health remain unknown.</p>',
        '<div class="rack-slots">',
    ]

    for m in chassis:
        dtype = m.get("device_type", "")
        is_cpu = "Programmable Logic Controller" in dtype
        is_comm = "Communications Adapter" in dtype or "Adapter" in dtype
        card_class = "is-cpu" if is_cpu else ("is-comm" if is_comm else "is-io")
        badge_text = "CPU" if is_cpu else ("COMM" if is_comm else "I/O")
        badge_css = "sev-low" if is_cpu else ("sev-info" if is_comm else "det")

        out.append(
            f'<div class="rack-card {card_class}">'
            f'<div>'
            f'<div class="rack-slot-label">SLOT {_e(m.get("slot", "-"))} '
            f'<span class="badge {badge_css}">{badge_text}</span></div>'
            f'<div class="rack-slot-model">{_e(m.get("model", "-"))}</div>'
            f'<div class="rack-slot-type">{_e(m.get("device_type", "-"))}</div>'
            f'</div>'
            f'<div class="rack-slot-fw">FW: {_e(m.get("firmware", "N/A"))}</div>'
            f'</div>'
        )

    out.append('</div></div>')
    return "".join(out)


def _render_host(h, decisions=None):
    cov = h.get("coverage") or {}
    cstat = cov.get("status")
    sev = h.get("risk_severity")
    p_label, p_css = _purdue_level(h.get("type"))

    head = [f'<div class="host" id="{_anchor(h["ip"])}"><div class="host-head">'
            f'<div><b style="font-size:16px">{_e(h.get("ip"))}</b> &nbsp;'
            f'{_badge(p_label, p_css)} &nbsp;{_e(h.get("type"))} '
            f'&middot; {_e(" ".join(x for x in (h.get("vendor"), h.get("model")) if x) or "vendor unknown")}'
            f'{" &middot; fw " + _e(h["firmware"]) if h.get("firmware") else ""}</div><div>']
    if sev and sev != "None":
        head.append(f'{_sev_badge(sev)} <b>{_e(h.get("risk_score"))}/100</b> ')
    if cstat in COVERAGE_LABEL:
        head.append(f'Coverage: {_badge(COVERAGE_LABEL[cstat], COVERAGE_CLASS[cstat])}')
    head.append("</div></div><div class=\"host-body\">")
    out = ["".join(head), _component_table(h)]
    for protocol, entry in (h.get("protocol_evidence") or {}).items():
        out.append(f'<details><summary>{_e(protocol)} identity evidence &middot; '
                   f'{_e(counts_text(entry["counts"]))}</summary>')
        if entry["observations"]:
            out.append('<table class="data"><tr><th>Subject</th><th>Reported fields</th>'
                       '<th>Source</th><th>Count</th><th>Observed (UTC)</th></tr>')
            for row in entry["observations"]:
                out.append("<tr>" + "".join(f"<td>{_e(v)}</td>" for v in describe(row)) + "</tr>")
            out.append("</table>")
        else:
            out.append("<p>No usable identity record was retained.</p>")
        out.append("</details>")
    for line in cve_lines(h):
        out.append(f'<div class="small">{_e(line)}</div>')

    for field, values in sorted((h.get("identity_conflicts") or {}).items()):
        out.append(f'<p class="gap"><b>Identity conflict for {_e(field)}</b> &mdash; '
                   + " | ".join(_e(value) for value in values)
                   + ". Verify identity before relying on the inventory value.</p>")

    explanation = h.get("score_explanation") or {}
    if explanation.get("model") == SCORE_MODEL:
        out.append(f'<p><b>Host triage {_e(explanation["score"])}/100</b> &middot; {_e(SCORE_MODEL)}'
                   f' &middot; Original review requests: {_e(explanation["review_count"])}'
                   f' &middot; Highest pending severity: {_e(explanation.get("review_peak") or "none")}</p>')
        if explanation.get("contributions"):
            out.append('<details><summary>How the host score was determined</summary>'
                       '<table class="data"><tr><th>Rule</th><th>Severity</th><th>Decision</th><th>Basis</th></tr>')
            for part in explanation["contributions"]:
                state = "Score driver" if part["index"] in explanation["drivers"] else part["state"]
                out.append(f'<tr><td>{_e(part["rule"])}</td><td>{_e(part["severity"])}</td>'
                           f'<td>{_e(state)}</td><td>{_e(part["reason"])}</td></tr>')
            out.append("</table></details>")
    elif h.get("risk_score") is not None:
        out.append('<p>Historical score (legacy or unversioned). Compare only within the same model.</p>')
    if explanation:
        out.append("<details><summary>Recorded score inputs and calculation</summary><pre>"
                   + _e(json.dumps(explanation, indent=2)) + "</pre></details>")
    boundary = [f for f in h.get("risks", []) if f.get("source") == "segmentation"]
    if boundary:
        out.append(f'<p class="gap">{len(boundary)} segmentation finding(s) outside the host score. '
                   '<a href="#section-iec62443">Review FR 5</a>.</p>')
    if h.get("summary") and not boundary:
        out.append(f'<p class="muted">{_e(h["summary"])}</p>')

    if h.get("s7_szl_status") is not None:
        state = s7_cpu_state(h)
        rows = [
            ("Installed firmware", h.get("s7_installed_firmware") or "Not verified", h.get("s7_firmware_source")),
            ("Bootloader", h.get("s7_bootloader") or "Not verified", h.get("s7_bootloader_source")),
            ("Basic hardware order number", h.get("s7_basic_hardware_order_number") or "Not reported", None),
            ("CPU operating state", f"{state} (reported in SZL 0x0424)" if state else "Not established",
             {"szl_id": "0x0424"} if state else None),
            ("Physical selector", h.get("keyswitch_mode") or "Not assessed", None),
            ("Access protection", h.get("protection_level") or "Not assessed", None),
            ("TIA project name", "Not queried by the S7 diagnostic probe", None),
        ]
        protection_status = h["s7_szl_status"].get("0x0232")
        if protection_status is not None:
            protection = h.get("s7_current_protection") or {}
            if protection.get("status") == "reported":
                if h.get("protection_level"):
                    protection_value = f"{h['protection_level']} (raw sch_rel code {protection['raw_code']})"
                else:
                    protection_value = f"Raw sch_rel code {protection['raw_code']} (meaning not independently verified)"
            elif protection.get("status") == "indeterminate":
                protection_value = "Indeterminate (sch_rel returned zero)"
            else:
                detail = s7_protection_reply_detail(h, str(protection_status).replace('_', ' '))
                protection_value = f"Unavailable: {detail}"
            rows.insert(6, ("Controller-reported protection (index 0x0004)",
                            protection_value, {"szl_id": "0x0232"}))
        transition = h.get("s7_operating_mode_transition") or {}
        if transition:
            requested = transition.get("requested_mode") or {}
            previous = transition.get("previous_mode") or {}
            detail = (f'{requested.get("label") or "Unrecognized"} (requested); '
                      f'previous: {previous.get("label") or "not decoded"}; '
                      f'mode byte: {transition.get("mode_byte")}; event: {transition.get("event_id")}')
            rows.insert(4, ("Operating-mode transition (protocol evidence)",
                            f"Mode byte: {transition.get('mode_byte')}; event: {transition.get('event_id')}" if state else detail,
                            transition))
        out.append('<h3>Siemens S7 diagnostic evidence</h3><table class="data kv">')
        for label, value, source in rows:
            source_text = ""
            if source and source.get("szl_id"):
                source_text = f' (SZL {source["szl_id"]}'
                if source.get("record_id"):
                    source_text += f', record {source["record_id"]}'
                source_text += ')'
            out.append(f'<tr><td>{_e(label)}</td><td>{_e(value)}{_e(source_text)}</td></tr>')
        out.append('</table>')

    # High-Impact Operational Alerts
    alerts = []
    if h.get("keyswitch_mode"):
        mode = str(h["keyswitch_mode"])
        if is_remote_programmable(mode):
            alerts.append(
                '<div class="op-alert op-alert-danger">'
                f'<div class="op-alert-title">⚠️ Operational Risk: Mode Selector in {_e(mode)}</div>'
                'The reported selector mode warrants review. '
                'Effective programming permissions were not tested.'
                '</div>'
            )
        elif mode.upper() == "RUN":
            alerts.append(
                '<div class="op-alert op-alert-info">'
                '<div class="op-alert-title">🔒 Mode Selector in RUN</div>'
                'Selector position alone cannot establish effective programming permissions.'
                '</div>'
            )

    protection_code = iec62443.protection_code(h)
    if protection_code == 1:
        alerts.append(
            '<div class="op-alert op-alert-warning">'
            '<div class="op-alert-title">Controller Protection Level 1 reported</div>'
            'Verify configured access rights with plant engineering. Write access was not tested.'
            '</div>'
        )
    if alerts:
        out.append("".join(alerts))

    # Deep Inspection & Security Posture Card (Native S7/CIP SZL Inspection)
    if (h.get("keyswitch_mode") or h.get("protection_level") is not None or h.get("mlfb")
            or h.get("component_name") or h.get("rockwell_keyswitch") or h.get("cip_device_state")):
        sp = ['<div class="security-posture"><b>Deep Protocol Inspection &amp; Security Posture:</b><br>']
        if h.get("keyswitch_mode"):
            kw = str(h["keyswitch_mode"])
            kw_badge = "sev-critical" if is_remote_programmable(kw) else ("sev-low" if kw.upper() == "RUN" else "sev-medium")
            sp.append(f'Mode selector: {_badge(kw, kw_badge)} ')
        if h.get("rockwell_keyswitch"):
            rk = str(h["rockwell_keyswitch"])
            rk_badge = "sev-critical" if "REMOTE" in rk.upper() else ("sev-low" if rk.upper() == "RUN" else "sev-medium")
            sp.append(f'Keyswitch: {_badge(rk, rk_badge)} ')
        if h.get("cip_device_state"):
            sp.append(f'&middot; Device state: <b>{_e(h["cip_device_state"])}</b> ')
        if h.get("protection_level") is not None:
            prot = str(h["protection_level"])
            prot_badge = "sev-critical" if protection_code == 1 else "sev-info"
            sp.append(f'&middot; Protection: {_badge(prot, prot_badge)} ')
        if h.get("component_name"):
            sp.append(f'&middot; System / Project: <b>{_e(h["component_name"])}</b> ')
        if h.get("mlfb"):
            sp.append(f'&middot; MLFB: <code>{_e(h["mlfb"])}</code> ')
        sp.append('</div>')
        out.append("".join(sp))

    # Chassis / Backplane Rack Layout (Native CIP Backplane Scanning)
    if h.get("chassis_modules"):
        chassis = h["chassis_modules"]
        out.append('<h3>Chassis / Backplane Rack Layout</h3>')
        # Visual rack cards
        out.append(_render_visual_chassis(h))
        # Detailed structured data table
        out.append('<table class="data"><tr><th>Slot</th><th>Module Model</th><th>Device Type</th><th>Firmware</th></tr>')
        for m in chassis:
            is_cpu = "Programmable Logic Controller" in m.get("device_type", "")
            row_style = ' style="background:#f0f7fc;font-weight:600"' if is_cpu else ''
            cpu_badge = ' <span class="badge sev-low">CPU</span>' if is_cpu else ''
            out.append(
                f'<tr{row_style}><td>Slot {_e(m.get("slot", "-"))}</td>'
                f'<td>{_e(m.get("model", "-"))}{cpu_badge}</td>'
                f'<td>{_e(m.get("device_type", "-"))}</td>'
                f'<td>{_e(m.get("firmware", "-"))}</td></tr>'
            )
        out.append('</table>')

    services = h.get("services") or h.get("ot_ports") or []
    if services:
        out.append('<h3>Service observations</h3>'
                   '<p class="small">Filtered ports do not confirm a service. Authentication assumptions '
                   'are protocol defaults, not verified access settings.</p>'
                   '<table class="data"><tr><th>Port</th><th>State</th><th>Protocol</th><th>Category</th>'
                   '<th>Authentication assumption (unverified)</th></tr>' + "".join(
            f'<tr><td>{_e(s.get("port"))}/{_e(s.get("transport", "tcp"))}</td><td>{_e(s.get("state"))}</td>'
            f'<td>{_e(s.get("protocol") or s.get("service") or "-")}</td><td>{_e(s.get("category") or "-")}</td>'
            f'<td>{_e(s.get("authentication") or "-")}</td></tr>' for s in services) + "</table>")

    findings = sorted(enumerate(h.get("risks", [])), key=lambda pair: (
        SEVERITY_ORDER.index(pair[1]["severity"]) if pair[1].get("severity") in SEVERITY_ORDER else 99))
    if findings:
        out.append("<h3>Findings</h3>" + "".join(
            _render_finding(f, (decisions or {}).get(index), h) for index, f in findings))
    else:
        out.append('<p class="muted">No findings were raised for this host'
                   + (" - but see its coverage gaps below." if cov.get("gaps") else ".") + "</p>")

    app_items = h.get("cve_applicability") or h.get("applicability") or []
    if app_items:
        out.append("<h3>CVE Applicability Preconditions</h3>"
                   '<p class="small">Each row describes one recorded rule. The same CVE may have multiple '
                   'rules. A confirmed rule match alone does not establish exploitability or feature access.</p>')
        out.append('<table class="data"><tr><th>CVE</th><th>Recorded verdict</th>'
                   '<th>Evidence scope</th><th>Recorded checks</th></tr>')
        subject = cve_evidence.context(h)
        for item in app_items:
            v = item.get("status", "unknown")
            basis = applicability.rule_basis(item, subject[0])
            explanation = cve_evidence.rule(item, *subject)
            detail = "<br>".join(_e(line) for line in cve_evidence.lines(explanation))
            pcs = " &middot; ".join(
                f'{_e(pc.get("name"))}: <b>{_e(pc.get("result"))}</b>'
                for pc in (item.get("preconditions") or []) if isinstance(pc, dict)
            )
            out.append(
                f'<tr><td>{_cve_links(item.get("cve"))}</td>'
                f'<td>{_badge(v, "det")}<br><span class="small">Rule confidence: '
                f'{_e(item.get("confidence") or "-")}</span></td>'
                f'<td>{_e(basis)}<br>{detail}</td><td class="small">{pcs or "-"}</td></tr>'
            )
        out.append("</table>")

    if cov.get("gaps"):
        out.append("<h3>Coverage gaps</h3><ul>" + "".join(f'<li class="gap">{_e(g)}</li>' for g in cov["gaps"]) + "</ul>")

    # --- evidence: what the device actually told us ---
    probes = h.get("probes") or []
    evidence = h.get("evidence") or []
    observations = h.get("identity_evidence") or {}
    if observations or probes or evidence or cov.get("checks"):
        ev = ["<details><summary>Evidence &amp; checks performed</summary>"]
        if observations:
            ev.append('<h3>Identity provenance</h3><table class="data"><tr>'
                      '<th>Attribute</th><th>Inventory value</th><th>Evidence value</th>'
                      '<th>Source</th><th>Kind</th><th>Count</th>'
                      '<th>First seen (UTC)</th><th>Last seen (UTC)</th></tr>')
            for field, rows in sorted(observations.items()):
                for row in rows:
                    source = source_label(row) if row.get("source") else "-"
                    cells = (field, h.get(field) or "-", row.get("value", "-"), source, row.get("kind", "-"),
                             row.get("count", "-"), row.get("first_seen") or "-", row.get("last_seen") or "-")
                    ev.append("<tr>" + "".join(f"<td>{_e(cell)}</td>" for cell in cells) + "</tr>")
            ev.append("</table>")
        if evidence:
            ev.append("<h3>Identification evidence</h3><ul>" + "".join(f"<li>{_e(x)}</li>" for x in evidence) + "</ul>")
        if h.get("detection_method"):
            ev.append(f'<p class="small muted">Classification method: {_e(h["detection_method"])} '
                      f'(confidence {_e(h.get("confidence"))}'
                      f'{", score " + _e(h["confidence_score"]) if h.get("confidence_score") is not None else ""}).</p>')
        if cov.get("checks"):
            ev.append('<h3>Checks</h3><table class="data"><tr><th>Check</th><th>Result</th><th>Detail</th></tr>' + "".join(
                f'<tr><td>{_e(c["check"])}</td><td>{_e(c["status"])}</td><td>{_e(c.get("detail"))}</td></tr>'
                for c in cov["checks"]) + "</table>")
        for p in probes:
            ev.append(
                f'<h3>Probe: {_e(p.get("probe"))} {_badge(p.get("status"), PROBE_CLASS.get(p.get("status"), "cov-na"))}</h3>'
                f'<div class="small muted">Command: <code>{_e(p.get("command"))}</code> &middot; '
                f'{_e(p.get("duration_s"))}s{(" &middot; " + _e(p["error"])) if p.get("error") else ""}</div>'
                f'<pre>{_e(p.get("output") or "(no output)")}</pre>')
        ev.append("</details>")
        out.append("".join(ev))

    out.append("</div></div>")
    return "".join(out)


def _section_hosts(data, review=None):
    out = ['<h2 id="section-hosts">6. Detailed Findings by Host</h2>']
    decisions = {}
    for row in (review or {}).get("findings", []):
        if row.get("id"):
            # Journal coordinates refer to snapshot order, before sorting hosts or findings.
            decisions.setdefault(row["host"], {})[row["index"]] = row
    relevant, others = [], []
    for index, host in sorted(enumerate(data), key=lambda item: _host_order(item[1])):
        group = relevant if _is_ot_relevant(host) else others
        group.append((index, host))
    if not data:
        return out[0] + '<p class="muted">No hosts to report.</p>'
    out.extend(_render_host(h, decisions.get(index)) for index, h in relevant)
    if others:
        out.append('<h3>Hosts with no OT services and no findings</h3><p class="small muted">' + ", ".join(
            f'<a href="#{_anchor(h["ip"])}">{_e(h["ip"])}</a>' for _, h in others) + "</p>")
        out.extend(_render_host(h, decisions.get(index)) for index, h in others)
    return "".join(out)


def _review_table(result):
    review = result["review"]
    approval = review["approval"]
    out = [f'<h3>Approved baseline &middot; {_e(review["baseline"])}</h3>',
           f'<p>Approved by {_e(approval["operator"])} at {_e(approval["at"])} '
           f'&mdash; {_e(approval["note"])}</p>',
           f'<p>{_e(review["pending"])} pending &middot; {_e(review["acknowledged"])} acknowledged. '
           'Maintenance labels describe observation time. All severities remain in effect.</p>']
    for window in review["windows"]:
        out.append(f'<p>Window #{_e(window["id"])} &middot; {_e(window["start"])} to {_e(window["end"])} '
                   f'&middot; {_e(window["ip"] or "all hosts")} / {_e(window["kind"] or "all events")} '
                   f'&mdash; {_e(window["note"])}</p>')
    if result["events"]:
        out.append('<table class="data"><tr><th>Host / event ID</th><th>Change</th>'
                   '<th>Maintenance</th><th>Decision</th></tr>')
        for event in result["events"]:
            ack = event["acknowledgement"]
            decision = f"Acknowledged by {ack['operator']} at {ack['at']} - {ack['note']}" if ack else "Pending"
            ids = ", ".join(f"#{key}" for key in event["window_ids"])
            out.append(f'<tr><td>{_e(event["ip"])}<br><code>{_e(event["event_id"])}</code></td>'
                       f'<td>{_e(event["severity"])} &middot; {_e(event["summary"])}</td>'
                       f'<td>{_e(event["maintenance"])} {_e(ids)}</td><td>{_e(decision)}</td></tr>')
        out.append("</table>")
    return "".join(out)


def _section_changes(diff, previous_timestamp, comparison=None):
    out = ['<h2 id="section-changes">7. Changes Since the Previous Scan</h2>']
    if comparison:
        out[0] = '<h2 id="section-changes">7. Change review</h2>'
        out.append(f'<p class="note">{_e(comparison)}</p>')
        if diff is None:
            return "".join(out)
    if diff is None:
        return out[0] + '<p class="muted">No previous scan was available to compare against.</p>'

    if diff.get("reviewed_drift"):
        out[0] = '<h2 id="section-changes">7. Change review</h2>'
        out.append(_review_table(diff["reviewed_drift"]))
    out.append(f'<p class="muted">Compared with the scan from {_e(previous_timestamp or "an earlier run")}.</p>')
    if any("Target scope" in reason for reason in diff.get("limitations", [])):
        out.append('<div class="callout"><b>Scope may differ.</b> Compare matching targets and exclusions '
                   'before treating a newly observed or missing host as an asset change.</div>')
    for reason in dict.fromkeys(diff.get("limitations", [])):
        out.append(f"<p><b>Limited comparison:</b> {_e(reason)}</p>")
    if diff.get("assurance"):
        out.append(f'<p>{_e(assurance.summary(diff["assurance"]))}</p>')
        out.append("<details><summary>Policy comparison</summary><pre>"
                   + _e(json.dumps(diff["assurance"], indent=2)) + "</pre></details>")
    unseen = diff.get("unobserved_hosts", [])
    if unseen:
        out.append(f'<p><b>Hosts not observed:</b> {_e(", ".join(unseen))}</p>')
    if not (diff.get("assurance") or unseen or diff["new_hosts"] or diff["removed_hosts"] or diff["host_changes"]):
        if diff.get("limitations"):
            return "".join(out) + "<p>No differences observed in available evidence.</p>"
        return "".join(out) + "<p>No changes detected.</p>"

    if diff["new_hosts"]:
        out.append(f'<p><b>New hosts ({len(diff["new_hosts"])}):</b> {_e(", ".join(diff["new_hosts"]))}</p>')
    if diff["removed_hosts"]:
        out.append(f'<p><b>Hosts no longer seen ({len(diff["removed_hosts"])}):</b> {_e(", ".join(diff["removed_hosts"]))}</p>')

    for ip, ch in sorted(diff["host_changes"].items()):
        items = [_e(note) for _, note in evidence_notes(ch)]
        if ch.get("new_ports"):
            label = "Newly observed ports: " if diff.get("limitations") else "Ports opened: "
            items.append(_e(label + ", ".join(f"{p}/{t}" for p, t in ch["new_ports"])))
        if ch.get("closed_ports"):
            items.append(_e("Ports closed: " + ", ".join(f"{p}/{t}" for p, t in ch["closed_ports"])))
        for field in ("vendor", "model", "firmware", "serial_number"):
            if ch.get(f"{field}_change"):
                old, new = ch[f"{field}_change"]
                items.append(_e(f"{field.title()} changed: {old} -> {new}"))
        if ch.get("severity_change"):
            old, new = ch["severity_change"]
            items.append(_e(f"Overall severity: {old} -> {new}"))
        for f in ch.get("new_findings", []):
            items.append("<b>NEW</b> " + _e(f'{f.get("severity", "")} - {f.get("finding", "")}'))
        for f in ch.get("resolved_findings", []):
            items.append("<b>RESOLVED</b> " + _e(f'{f.get("severity", "")} - {f.get("finding", "")}'))
        out.append(f'<h3><a href="#{_anchor(ip)}">{_e(ip)}</a></h3><ul>'
                   + "".join(f"<li>{x}</li>" for x in items) + "</ul>")
    return "".join(out)


def _section_appendix():
    bands = ", ".join(f"{k} = {v}" for k, v in BANDS.items())
    weights = ", ".join(f"{k} = {v}" for k, v in SEVERITY_WEIGHTS.items())
    mult = ", ".join(f"{k} x{v}" for k, v in ASSET_MULTIPLIERS.items())
    return (
        '<h2 id="section-appendix">Appendix: Definitions</h2>'
        '<table class="data kv">'
        f'<tr><td>Host triage ({SCORE_MODEL})</td><td>Maximum eligible band ({_e(bands)}). '
        'Observed exposures and applicable curated matches qualify. An open port alone cannot establish access rights. Unverified matches need separate review. '
        'These project-defined ranks exclude segmentation. Site consequences, likelihood and safety require '
        'operator assessment. See FIRST CVSS v4.0 User Guide and NIST SP 800-82 Rev. 3.</td></tr>'
        f'<tr><td>Legacy score (0-100)</td><td>Sum of finding weights ({_e(weights)}), multiplied by an asset-criticality '
        f'factor ({_e(mult)}; other types x1.0), capped at 100. It ranks hosts for triage; it is not a '
        f'probability of compromise.</td></tr>'
        '<tr><td>Severity</td><td>Critical / High / Medium / Low / Info - the seriousness of the issue if it applies. '
        'Info findings are things to verify, not confirmed problems.</td></tr>'
        '<tr><td>Priority P1-P5</td><td>Relative remediation order only (P1 first).</td></tr>'
        '<tr><td>Coverage</td><td><b>Full</b>: assessed with no gaps. <b>Partial</b>: assessed but some checks could '
        'not run. <b>Limited</b>: OT services present but nothing authoritative was learned. '
        '<b>No OT services</b>: OT checks do not apply.</td></tr>'
        '<tr><td>Purdue Model (ISA-95)</td><td><b>Level 1</b>: Basic control (PLCs, SIS, Remote I/O). '
        '<b>Level 2</b>: Area supervisory (HMIs). <b>Level 3</b>: Operations infrastructure '
        '(historians, SCADA servers and workstations). Confirm actual placement with site engineering.</td></tr>'
        '<tr><td>IEC 62443 Alignment</td><td>Review topics only. Formal assessment requires the applicable system scope, site records and controls.</td></tr>'
        '</table>'
        '<h3>Limitations</h3><p class="small">Results reflect the network as reachable from the scanning host at the '
        'time of the scan; a different vantage point may expose different services. Vulnerability matching uses a '
        'curated local database (and NVD when enabled) and is not exhaustive. Firmware-dependent checks are '
        'inconclusive where firmware could not be read. This report supports, and does not replace, review by '
        'someone who knows the plant.</p>'
    )


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------

def render_html(data, scan_ctx=None, diff=None, previous_timestamp=None, snapshot_timestamp=None,
                *, comparison=None, show_changes=True, review=None):
    ctx = scan_ctx or {}
    target = ctx.get("target")

    if review is None:
        review = quality.assess({"hosts": data, "scan": ctx})
        review["journal_error"] = "Standalone rendering. Local decisions were not loaded."
    controllers = _section_controllers(data, review)
    body = [
        _section_summary(data, ctx, review),
        controllers,
        _section_methodology(scan_ctx),
        _section_inventory(data),
        _section_evidence(review),
        _section_iec62443(data, ctx),
        _section_segmentation(ctx),
        _section_remediation(data),
        _section_coverage(data, ctx),
        _section_hosts(data, review),
        _section_changes(diff, previous_timestamp, comparison) if show_changes else "",
        _section_appendix(),
    ]
    return _document(target, _render_nav_bar(bool(ctx.get("segmentation")), show_changes, bool(controllers)),
                     _render_executive_header(ctx, target, snapshot_timestamp, data), body)


def _document(target, navigation, header, sections, *, executive=False, title=None):
    title = title or ("OT Executive Brief" if executive else "OT Network Assessment")
    layout = "page brief" if executive else "page"
    body = [navigation, "<main>", header]
    for section in sections:
        if section:
            # The report markup is trusted here. Device strings have already been escaped.
            section = section.replace("<table ", '<div class="scroll" tabindex="0"><table ')
            section = section.replace("</table>", "</table></div>")
            body.append("<section>" + section + "</section>")
    body.extend([
        '<div class="footer">Generated by OT-Recon. Contains industrial asset and security vulnerability data &mdash; '
        'handle in strict accordance with your organisation\'s cybersecurity data classification policy.</div>',
        '</main>',
    ])

    return (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        # Belt and braces: the page has no scripts, and this forbids any.
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
        f'<title>{title}{" - " + _e(target) if target else ""}</title>'
        f'<style>{CSS}</style></head><body><div class="{layout}">' + "".join(body) + "</div></body></html>"
    )


def executive_path(path, extension=".html"):
    path = Path(path)
    return path.with_name(path.stem + ".executive" + extension)


def available_report_path(path, extension=".html"):
    """Keep the engineering file and its executive companion on one revision."""
    path = candidate = Path(path)
    revision = 0
    while candidate.exists() or executive_path(candidate, extension).exists():
        revision += 1
        candidate = path.with_name(f"{path.stem}_{revision}{path.suffix}")
    return candidate


def _brief_changes(diff, previous_timestamp, comparison):
    heading = '<h2>Change review</h2>'
    if diff is None:
        return heading + '<p>No comparison available. Change status is unknown.</p>'
    baseline = "Explicit" if (comparison or "").startswith("Explicit") else "Previous"
    lines = [heading, f'<p>{baseline} assessment &middot; {_e(previous_timestamp or "Date unavailable")}</p>']
    if diff.get("limitations") or "legacy" in (comparison or "").lower():
        lines.append('<p class="gap">Limited comparison. Verify scope and collection differences '
                     'before acting on these counts.</p>')
    labels = (("new_hosts", "newly observed"), ("host_changes", "changed"),
              ("unobserved_hosts", "unobserved"), ("removed_hosts", "reported removed"))
    lines.append('<p>Assets &middot; ' + ' &middot; '.join(
        f'{len(diff.get(key) or [])} {label}' for key, label in labels) + '</p>')
    if diff.get("assurance"):
        lines.append('<p>See the engineering report for the policy comparison.</p>')
    approvals = (diff.get("reviewed_drift") or {}).get("review")
    if approvals:
        lines.append(f'<p>Approved baseline events &middot; {_e(approvals["pending"])} pending '
                     f'&middot; {_e(approvals["acknowledged"])} acknowledged</p>')
    return "".join(lines)


def render_executive_html(data, scan_ctx=None, diff=None, previous_timestamp=None, snapshot_timestamp=None,
                          *, comparison=None, show_changes=True, review=None):
    """Project aggregate evidence only. Never embed the engineering DOM or free-text findings."""
    ctx = scan_ctx or {}
    if review is None:
        review = quality.assess({"hosts": data, "scan": ctx})
    counts = _severity_counts(data)
    counts.update(f.get("severity") for f in ctx.get("segmentation_findings") or [])
    high = counts["Critical"] + counts["High"]
    coverage = review["coverage"]
    gaps = coverage["partial"] + coverage["limited"]
    conflicts = review["conflicted_hosts"]
    violations = (ctx.get("segmentation") or {}).get("violations") or len(
        (ctx.get("assurance") or {}).get("violations") or [])
    synthetic = " &middot; Synthetic demonstration" if ctx.get("synthetic") else ""
    date = ctx.get("finished") or snapshot_timestamp or "Date unavailable"
    header = (f'<header class="exec-header"><div class="kicker">OT-Recon / Executive brief{synthetic}</div>'
              '<h1>Operational technology assessment</h1>'
              f'<div class="exec-sub">{_e(date)} &middot; '
              f'{"Passive observation" if ctx.get("mode") == "passive" else "Asset assessment"}</div></header>')
    metrics = [(len(data), "Assets recorded"), (sum(counts.values()), "Reported findings"),
               (high, "Critical or high"), (conflicts, "Assets with conflicts")]
    controllers = sum(_controller_record(h, (components.inventory(h) or {}).get("items", [])) for h in data)
    summary = ('<h2>Assessment overview</h2>'
               f'<p>Assets with controller evidence &middot; {controllers} of {len(data)}</p>'
               + _overview(metrics, counts)
               + '<p class="small">Reported severities include unverified findings and retain the original '
                 'ratings after review. Counts do not measure business impact or prove compliance.</p>')
    actions = []
    if not data:
        actions.append("No assets recorded. Verify assessment scope and collection before drawing conclusions.")
    if high:
        actions.append("Have engineering check critical and high findings against operator decisions, "
                       "then agree on owners and safe maintenance windows for confirmed exposures.")
    if violations:
        actions.append(f'Review recorded segmentation violations with network owners ({_e(violations)} recorded).')
    evidence = ['<h2>Evidence and operator review</h2>',
                f'<p>Asset coverage &middot; {coverage["full"]} full &middot; {gaps} partial or limited '
                f'&middot; {coverage["unknown"]} unknown &middot; {coverage["n/a"]} not applicable</p>']
    sources = [advisories.quality(r) for host in data for r in host.get("risks") or [] if r.get("cve")]
    if sources:
        levels = [cve_evidence.view(host, r)["confidence"] for host in data
                  for r in host.get("risks") or [] if r.get("cve")]
        counts_by_level = " &middot; ".join(f"{levels.count(k)} {k}" for k in cve_evidence.LEVELS)
        evidence.append(f'<p>Applicability evidence &middot; {counts_by_level}. '
                        'Support describes recorded rule checks alone.</p>')
        evidence.append(f'<p>CVE finding occurrences &middot; {len(sources)} total &middot; '
                        f'{sources.count("Source limitations")} with source limitations &middot; '
                        f'{sources.count("Unrecorded")} without advisory metadata. '
                        'Metadata alone cannot establish applicability.</p>')
    if review["gaps"]:
        evidence.append(f'<p>Assessment-wide evidence gaps &middot; {len(review["gaps"])}</p>')
    if not review["scan_coverage_recorded"]:
        evidence.append('<p>Assessment-wide coverage was not recorded.</p>')
    if gaps or coverage["unknown"] or review["gaps"] or not review["scan_coverage_recorded"] or any(
            asset["gaps"] for asset in review["assets"]):
        actions.append("Resolve collection gaps or document limitations before accepting residual risk.")
    if conflicts:
        actions.append("Reconcile conflicting asset evidence before approving device-specific changes.")
    if review.get("findings") is None:
        evidence.append('<p>Operator decisions unavailable for this export.</p>')
    else:
        states = Counter(row["state"] for row in review["findings"])
        evidence.append(f'<p>Open reviews &middot; {review["open_reviews"]} (including {states["reopened"]} reopened)'
                        f' &middot; {states["confirmed"]} confirmed &middot; '
                        f'{states["false_positive"] + states["not_applicable"]} dismissed or inapplicable '
                        f'&middot; {states["unreviewed"]} unreviewed</p>')
        if review["open_reviews"]:
            actions.append("Assign open reviews to asset owners and revisit decisions reopened by new evidence.")
    if review.get("carry_warning") or review["incomplete_reviews"]:
        evidence.append('<p class="gap">Review records are incomplete.</p>')
    if not actions:
        actions.append("Review remaining findings with asset owners and schedule the next assessment.")
    decisions = '<h2>Recommended decisions</h2><ol>' + "".join(f'<li>{a}</li>' for a in actions) + '</ol>'
    sections = [summary, decisions, "".join(evidence)]
    if show_changes:
        sections.append(_brief_changes(diff, previous_timestamp, comparison))
    return _document(None, "", header, sections, executive=True)


def export_html(data, path, scan_ctx=None, diff=None, previous_timestamp=None, snapshot_timestamp=None,
                *, comparison=None, show_changes=True, review=None, executive=False):
    content = render_html(data, scan_ctx=scan_ctx, diff=diff,
                          previous_timestamp=previous_timestamp, snapshot_timestamp=snapshot_timestamp,
                          comparison=comparison, show_changes=show_changes, review=review)
    if executive:
        brief = render_executive_html(data, scan_ctx, diff, previous_timestamp, snapshot_timestamp,
                                      comparison=comparison, show_changes=show_changes, review=review)
        companion = executive_path(path)
        with storage.publish(path, companion) as (engineering, f):
            engineering.write(content)
            f.write(brief)
            f.flush()
        print(f"[+] Executive brief written to {companion}")
    else:
        with storage.output(path, replace=True) as f:
            f.write(content)
    print(f"[+] HTML report written to {path}")


def render_dossier(result):
    """Self-contained engineering record for one site-local asset."""
    def grid(labels, rows):
        body = "".join("<tr>" + "".join(f"<td>{_e(v if v is not None else 'Unknown')}</td>"
                                       for v in row) + "</tr>" for row in rows)
        if not body:
            return '<p class="muted">No records available.</p>'
        return ('<table class="data"><tr>' + "".join(f"<th>{_e(v)}</th>" for v in labels)
                + "</tr>" + body + "</table>")

    def detail(label, value):
        return (f'<details><summary>{_e(label)}</summary><pre>' +
                _e(json.dumps(value, ensure_ascii=False, indent=2)) + '</pre></details>')

    title = result["site"] + " / " + result["id"]
    rows = result["timeline"]
    latest = result["latest"] or {}
    identity = latest.get("evidence", {})
    register = result["register"] or {}
    findings = register.get("findings", [])
    profile = result["profile"]
    header = ('<header class="exec-header"><div class="kicker">OT-Recon / Asset 360°</div>'
              f'<h1>{_e(identity.get("model") or title)}</h1><div class="exec-sub">{_e(title)} &middot; '
              f'{_e(result["status"])} &middot; '
              f'{len(rows)} linked observations &middot; {_e(latest.get("ip") or "No current address")}</div></header>'
              f'<div class="stamp">Generated {_e(datetime.now(timezone.utc).isoformat(timespec="seconds"))}</div>')
    overview = '<p>Latest means last linked import. Source times can be earlier than prior imports.</p>'
    overview += "".join(f'<p class="gap">{_e(w)}</p>' for w in result["warnings"])
    overview += grid(["Asset owner", "Criticality", "Addresses", "Document references"], [
        (profile["owner"], register.get("criticality"), ", ".join(result["addresses"]),
         " · ".join(profile["references"]) or "None recorded")])
    overview += grid(["Identity attribute", "Latest recorded value", "Disputed values"], (
        (field.replace("_", " ").capitalize(), identity.get(field), (identity.get("identity_conflicts") or {}).get(field, "—"))
        for field in ("vendor", "model", "serial_number", "firmware", "mac", "component_name", "mlfb", "device_type")))
    lifecycle = grid(["Observation", "Assessment", "IP", "Firmware", "Coverage", "Score / model", "Events"], (
        (r["observation"], r.get("finished") or r["stamp"], r["ip"], r["evidence"].get("firmware"),
         (r.get("coverage") or {}).get("status"),
         f'{r["score"]} / {r.get("score_model")}' if r["score"] is not None else None,
         ", ".join(e["kind"] for e in r["events"])) for r in rows))
    transitions = [(r["observation"], e["kind"].replace("_", " "), e.get("component", "—"),
                    e.get("field") or e.get("fields") or "—", e.get("before", "—"), e.get("after", "—"))
                   for r in rows for e in r["events"] if e["kind"] not in ("observed", "first_seen")]
    if transitions:
        lifecycle += grid(["Observation", "Change", "Component", "Field", "Before", "After"], transitions)
    if result["related"]:
        lifecycle += ('<h3>Original match concerns</h3><p>Candidate relationships are not confirmed replacements.</p>'
                      + grid(["Observation", "Address", "Reason", "Candidates", "Linked asset"], (
                          (r["observation"], r["address"], r["reason"], ", ".join(r["candidates"]),
                           r["linked"] or "Unresolved") for r in result["related"])))
    risks = '<p>Absence alone cannot verify remediation. Risk acceptance does not change technical severity.</p>'
    risks += grid(["Finding", "Severity", "Last seen", "Technical", "Work", "Owner", "Deadline", "Acceptance"], (
        (r["detail"].get("finding"), r["detail"].get("severity"), r["last_observed"],
         (r["technical"] or {}).get("state"), r["work_state"], (r["work"] or {}).get("owner"),
         "Overdue · " + r["work"]["due"] if r["overdue"] else (r["work"] or {}).get("due"),
         r["acceptance_state"]) for r in findings))
    for r in findings:
        technical = r["technical"] or {}
        risks += f'<h3>{_e(r["detail"].get("finding") or r["finding"])}</h3>'
        risks += '<p>' + ("Present in latest observation." if r["present"] else "Previously observed.")
        if r["verification_supported"]:
            risks += ' Comparable evidence is available for closure review.'
        risks += '</p>'
        if r["detail"].get("recommendation"):
            risks += f'<p>{_e(r["detail"]["recommendation"])}</p>'
        if technical.get("history"):
            risks += grid(["Technical decision", "Operator", "Time", "Rationale"],
                          ((e["state"], e["operator"], e["recorded"], e["note"]) for e in technical["history"]))
        if technical.get("carry"):
            risks += detail("Prior decision and evidence", technical["carry"])
        risks += detail("Finding evidence", r["detail"])
    bases = '<p>Exact links to approved or revoked site snapshots. Approval does not certify the current asset.</p>'
    bases += grid(["Baseline", "Status", "Observation", "Approved at", "Snapshot digest"],
                  ((b["name"], b["status"], b["observation"], b["at"], b["digest"]) for b in result["baselines"]))
    communications = '<p>Recorded conduit findings only. Reachability does not establish observed traffic.</p>'
    communications += grid(["Observation", "Basis", "Source", "Destination", "Port", "Transport", "Evidence"],
                           ((c["observation"], c["basis"], c["source"], c["destination"], c["port"],
                             c["transport"], c["evidence"]) for r in rows for c in r.get("communication", [])))
    records = ""
    for r in rows:
        records += f'<h3>#{r["observation"]} · {_e(r["source"])}</h3>'
        records += grid(["Mode", "Address", "Zone", "Original match", "Snapshot digest"],
                        [(r["mode"], r["ip"], r.get("zone"), r["reason"], r["digest"])])
        records += _component_table(r["evidence"])
        records += detail("Identity and protocol evidence",
                          {k: v for k, v in r["evidence"].items() if k != "component_inventory"})
        if r.get("coverage"):
            records += detail("Coverage and limitations", r["coverage"])
    journal = grid(["Observation", "Recorded", "Operator", "Action", "Decision details"], (
        (r["observation"], r["recorded"], r["operator"], r["kind"],
         " · ".join(f"{key} = {value}" for key, value in r["detail"].items() if value is not None))
        for r in result["journal"]))
    contents = [("Overview", overview), ("Lifecycle and firmware", lifecycle), ("Findings and remediation", risks),
                ("Site baselines", bases), ("Communication", communications),
                ("Components and evidence", records), ("Operator journal", journal)]
    nav = '<nav class="report-nav"><div class="nav-brand">ASSET 360°</div><div class="nav-links">'
    sections = []
    for i, (label, body) in enumerate(contents, 1):
        nav += f'<a href="#asset-{i}"><span>{i:02}</span>{label}</a>'
        sections.append(f'<h2 id="asset-{i}">{label}</h2>' + (body or "<p>No records available.</p>"))
    return _document(title, nav + '</div></nav>', header, sections, title="OT-Recon Asset Dossier")


def render_asset_timeline(result):
    """Self-contained local report. Preserve historical decisions after corrections."""
    def details(value):
        return "<pre>" + _e(json.dumps(value, ensure_ascii=False, indent=2)) + "</pre>"

    title = f'{_e(result["site"])} / {_e(result["id"])}'
    out = [f'<!doctype html><html lang="en"><meta charset="utf-8"><title>{title}</title>',
           """<style>body{font:16px/1.55 system-ui;max-width:64rem;margin:3rem auto;padding:1rem;
           color:#182e38;background:#f5f8fa}article{background:white;padding:1rem;margin:1rem 0;
           border-left:4px solid #007975}pre{white-space:pre-wrap;overflow-wrap:anywhere}
           summary{cursor:pointer}h2{color:#075f61}@media print{details>pre{display:block}}</style>""",
           f'<h1>{title}</h1><p>{_e(result["status"])} &middot; {result["observations"]} linked observations</p>',
           '<h2>Current associations in import order</h2>',
           '<p>Source times can precede earlier imports. Reasons describe the original match.</p>']
    for row in result["timeline"]:
        out.append(f'<article><strong>#{row["observation"]} &middot; {_e(row["ip"])}</strong> &middot; '
                   f'{_e(row["source"])} &middot; {_e(row["stamp"] or "time unknown")}'
                   f'<p>Original reason: {_e(row["reason"])}</p>')
        if row.get("score") is not None:
            out.append(f'<p>Score {_e(row["score"])} &middot; {_e(row.get("score_model") or "unversioned")}</p>')
        out.append(_component_table(row["evidence"]))
        for event in row["events"]:
            change = f'{event.get("before")} -> {event.get("after")}' if "before" in event else ""
            subject = event.get("component", "")
            out.append(f'<p>{_e(event["kind"])} {_e(subject)} {_e(event.get("field", ""))} {_e(change)}</p>')
        out.append('<details><summary>Observation and source digest</summary>' + details(row) +
                   '</details></article>')
    out.append('<h2>Decision and observation journal</h2>')
    for entry in result["journal"]:
        out.append(f'<article>{_e(entry["recorded"])} &middot; {_e(entry["operator"])} &middot; '
                   f'<strong>{_e(entry["kind"])}</strong> &middot; #{entry["observation"] or "-"}'
                   + details(entry["detail"]) + '</article>')
    return "".join(out) + "</html>"
