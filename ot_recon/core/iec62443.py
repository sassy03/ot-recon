"""Report-only alignment of recorded observations to IEC 62443 review topics."""
from ot_recon.core.identity import normalized
from ot_recon.core.protocols.s7 import PROTECTION_TEXT, is_protection_level_1

ADVERSE = "Adverse evidence observed"
PARTIAL = "Partially assessed"
SUPPORTING = "Supporting evidence observed"
UNKNOWN = "Insufficient evidence"
MANUAL = "Manual verification required"

_TOPICS = (
    ("Identification and Authentication Control",
     "Verify identity, authentication and session policies for each service."),
    ("Use Control",
     "Review configured roles and effective privileges with plant engineering."),
    ("System Integrity",
     "Check advisory applicability, installed fixes and integrity controls."),
    ("Data Confidentiality",
     "Verify encryption settings and the sensitivity of data actually exchanged."),
    ("Restricted Data Flow",
     "Compare the approved zone model, observed paths and enforcement records."),
    ("Timely Response to Events",
     "Review logging, alert delivery, incident handling and response exercises."),
    ("Resource Availability",
     "Review redundancy, recovery tests, backups and capacity records."),
)


def _services(host, add):
    seen = set()
    for source in ("services", "ot_ports", "ports"):
        for service in host.get(source) or []:
            if service.get("state") != "open":
                continue
            port = service.get("port")
            key = (port, service.get("transport", "tcp"))
            protocol = service.get("protocol") or service.get("service") or "unidentified"
            if key not in seen:
                seen.add(key)
                add(1, PARTIAL, source, f"{protocol} on {port}/{key[1]}. Authentication unverified.")
            if str(protocol).lower() in {"http", "ftp", "telnet"} or port in (21, 23, 80):
                add(4, PARTIAL, source, f"Possible cleartext service on {port}/{key[1]}. Payload protection unknown.")


def protection_code(host):
    """Use an unambiguous protection value. A selector position is not a permission."""
    raw = host.get("s7_current_protection") or {}
    level = host.get("protection_level")
    code = None
    if is_protection_level_1(level):
        code = 1
    for number in (2, 3):
        if str(level).strip().casefold() in (str(number), f"level {number}", PROTECTION_TEXT[number].casefold()):
            code = number
    if not raw:
        return code
    reported = raw.get("raw_code")
    if raw.get("status") != "reported" or type(reported) is not int or reported not in PROTECTION_TEXT:
        return None
    return reported if level is None or reported == code else None


def _protection(host, add):
    code = protection_code(host)
    source = "s7_current_protection" if host.get("s7_current_protection") else "protection_level"
    if code:
        add(2, ADVERSE if code == 1 else PARTIAL, source,
            f"Reported protection Level {code}. Effective access rights unverified.")
    elif host.get("s7_current_protection") or host.get("protection_level") is not None:
        add(2, UNKNOWN, source, "Protection evidence is ambiguous or indeterminate.")


def _integrity(host, add):
    verdicts = {code: item.get("status") for item in host.get("cve_applicability") or []
                for code in item.get("cve_ids") or [item.get("cve")]}
    for finding in host.get("risks") or []:
        for code in str(finding.get("cve") or "").split(","):
            code = code.strip()
            if not code or verdicts.get(code) == "not_applicable":
                continue
            detection = finding.get("detection") or "unverified"
            strong = (detection == "version_matched" and normalized("firmware", host.get("firmware"))
                      and not host.get("identity_conflicts")
                      and verdicts.get(code) in (None, "confirmed")
                      and finding.get("severity") in ("Critical", "High"))
            detail = f"{code} / {detection} / applicability {verdicts.get(code) or 'unverified'}"
            if host.get("identity_conflicts"):
                detail += " / conflicting identity"
            add(3, ADVERSE if strong else PARTIAL, finding.get("source") or "risks", detail)


def _segmentation(findings, add):
    for item in findings:
        rule = item.get("rule_id")
        legacy = (item.get("source") == "segmentation" and
                  str(item.get("finding")).startswith("Undeclared conduit:"))
        if rule == "zone.conduit" or legacy:
            add(5, ADVERSE, "zone.conduit", item.get("finding") or "Policy violation")
        elif rule == "zone.unassigned" or item.get("source") == "segmentation":
            add(5, PARTIAL, "segmentation", item.get("finding") or "Review zone assignment.")


def assess(hosts, scan=None):
    """Build a fresh view. Never persist conclusions in signed-off snapshot context."""
    scan = scan or {}
    records = {i: {} for i in range(1, 8)}

    def recorder(ip):
        def add(number, status, source, detail):
            key = (ip, status, source, detail)
            records[number][key] = dict(ip=ip, status=status, source=source, detail=detail)
        return add

    for host in hosts:
        add = recorder(host.get("ip"))
        _services(host, add)
        _protection(host, add)
        _integrity(host, add)
        _segmentation(host.get("risks") or [], add)

    for item in scan.get("segmentation_findings") or []:
        _segmentation([item], recorder(item.get("ip")))
    add = recorder(None)
    summary = scan.get("segmentation") or {}
    policy = scan.get("assurance") or {}
    violations = summary.get("violations") or len(policy.get("violations") or [])
    if violations:
        add(5, ADVERSE, "segmentation", f"{violations} recorded violation(s) against site policy.")
    if summary.get("unzoned"):
        add(5, PARTIAL, "segmentation", f"{summary['unzoned']} asset(s) outside the zone model.")
    for conduit in policy.get("conduits") or []:
        basis = conduit.get("status")
        path = f"{conduit.get('from')} to {conduit.get('to')}"
        if basis == "traffic":
            add(5, SUPPORTING, "assurance", f"{path} matched observed traffic.")
        elif basis == "reachability":
            add(5, PARTIAL, "assurance", f"{path} matched scanner reachability only.")
        else:
            add(5, UNKNOWN, "assurance", f"{path} lacks matching observations.")

    rows = []
    for n, (name, check) in enumerate(_TOPICS, 1):
        items = list(records[n].values())
        states = {item["status"] for item in items}
        if n >= 6:
            status = MANUAL
        elif ADVERSE in states:
            status = ADVERSE
        elif PARTIAL in states or (SUPPORTING in states and UNKNOWN in states):
            status = PARTIAL
        elif SUPPORTING in states:
            status = SUPPORTING if hosts else UNKNOWN
        else:
            status = UNKNOWN
        ips = sorted({item["ip"] for item in items if item["ip"]})
        rows.append(dict(id=f"FR {n}", name=name, status=status, evidence=items,
                         affected_hosts=ips, affected_count=len(ips), recommendation=check))

    limitations = []
    if scan.get("synthetic"):
        limitations.append("Synthetic demonstration data. No operational assessment was performed.")
    if not hosts:
        limitations.append("No assets recorded.")
    limited = sum((h.get("coverage") or {}).get("status") != "full" or
                  bool((h.get("coverage") or {}).get("gaps")) for h in hosts)
    if limited:
        limitations.append(f"{limited} asset(s) have incomplete or unknown assessment coverage.")
    if scan.get("mode") == "passive":
        limitations.append("Passive observations cannot establish absence.")
        limitations.extend(((scan.get("passive") or {}).get("quality") or {}).get("warnings") or [])
    return {"version": 1, "requirements": rows, "limitations": limitations}
