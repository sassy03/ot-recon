# main.py

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from ot_recon import __version__
from ot_recon.core.scanner import (
    discover_hosts, scan_live_hosts, clear_artifacts, get_nmap_version,
)
from ot_recon.core.parser import parse_results
from ot_recon.core.enricher import enrich
from ot_recon.core.reporter import (
    generate_report, generate_diff_report, print_coverage_summary,
    print_segmentation_summary,
)
from ot_recon.core.classifier import classify
from ot_recon.core.risk import assess_risk
from ot_recon.core.fingerprinter import fingerprint
from ot_recon.core.exporter import export_json, export_csv
from ot_recon.core.report_html import export_html
from ot_recon.core.paths import OUTPUT_DIR, AUDIT_DIR, PROJECT_ROOT
from ot_recon.core.netutils import get_local_ips
from ot_recon.core.config import load_config
from ot_recon.core import history, runner, profiles, guardrails, coverage, plan, applicability
from ot_recon.core import pcap, passive, drift, zones, alerting, demo


def banner():
    from rich.console import Console
    from rich.panel import Panel
    from rich.text import Text
    from rich import box

    console = Console()
    logo = (
        r"   ___ _____   ____  _____ ____ ___  _   _ " + "\n"
        r"  / _ \_   _| |  _ \| ____/ ___/ _ \| \ | |" + "\n"
        r" | | | || |   | |_) |  _|| |  | | | |  \| |" + "\n"
        r" | |_| || |   |  _ <| |__| |__| |_| | |\  |" + "\n"
        r"  \___/ |_|   |_| \_\_____\____\___/|_| \_|" + "\n"
    )
    t = Text()
    t.append(logo + "\n", style="bold cyan")
    t.append("  OT/ICS RECONNAISSANCE TOOL\n", style="bold white")
    t.append(f"  Version: v{__version__}  |  Safety Guardrails Active  |  Author: Abhinav\n", style="cyan")
    t.append("  Vendor Profiles: Siemens S7 | Rockwell EtherNet/IP | B&R Automation", style="dim white")

    console.print(Panel(t, border_style="cyan", box=box.ROUNDED, expand=False))


def build_parser():
    parser = argparse.ArgumentParser(
        prog="ot-recon",
        description="OT Network Recon Tool (Safe & OT-aware)",
        epilog=f"Author: Abhinav | Version: v{__version__}"
    )
    parser.add_argument("--version", action="version", version=f"ot-recon v{__version__}")

    subparsers = parser.add_subparsers(dest="command")

    # --- scan ---
    scan_p = subparsers.add_parser("scan", help="Discover and fingerprint OT assets on a subnet")
    scan_p.add_argument("target", help="Target subnet (e.g. 192.168.1.0/24)")
    scan_p.add_argument("--verbose", action="store_true", help="Show detailed scan output")
    scan_p.add_argument(
        "--udp", action="store_true",
        help="Also scan UDP OT ports (EtherNet/IP I/O, SNMP). Requires root/sudo."
    )
    scan_p.add_argument(
        "--workers", type=int, default=None,
        help="Concurrent fingerprinting workers (default: set by the scan profile)"
    )
    scan_p.add_argument(
        "--format", choices=["table", "json", "csv", "html", "all"], default=None,
        help="Output format(s). 'table' prints to console; 'json'/'csv'/'html'/'all' "
             "also write report file(s) to the output dir. (default: from config)"
    )
    scan_p.add_argument(
        "--report-name", type=str, default=None,
        help="Custom filename for exported report(s) without extension (saved under output/<name>.<ext>). "
             "Default: timestamped name (output/report_YYYYMMDD_HHMMSS.<ext>)."
    )
    scan_p.add_argument(
        "--outfile", type=str, default=None,
        help="Base path/name for exported report file(s) (extension is added "
             "automatically). Takes precedence over --report-name."
    )
    scan_p.add_argument(
        "--config", type=str, default=None,
        help="Path to a site-specific config YAML, layered on top of "
             "data/config.yaml (only needs to contain the keys you want to override)."
    )
    scan_p.add_argument(
        "--no-history", action="store_true",
        help="Don't save this run as a history snapshot (skips output/history/*.json)."
    )
    scan_p.add_argument(
        "--compare", type=str, default=None, metavar="SNAPSHOT",
        help="Report only what changed against this snapshot (a path, a file name in "
             "output/history/, or a bare timestamp). Also feeds the HTML delta view."
    )
    scan_p.add_argument(
        "--fail-on-drift", type=str, default="none",
        choices=["none", "low", "medium", "high", "critical"],
        help="Exit 3 when drift against --compare reaches this severity (for scheduled runs)."
    )
    scan_p.add_argument(
        "--webhook", type=str, default=None, metavar="URL",
        help="POST the --compare drift verdict as JSON to this http(s) endpoint when "
             "there is any drift."
    )
    scan_p.add_argument(
        "--webhook-timeout", type=float, default=5.0, metavar="SECONDS",
        help="Timeout for the webhook POST (default: 5s)."
    )
    scan_p.add_argument(
        "--cve-live", action="store_true", default=None,
        help="Supplement local CVE correlation with a live NVD lookup (needs internet; "
             "requires 'pip install -e \".[cve-live]\"'). Set NVD_API_KEY env var for higher "
             "rate limits. Default: from config (cve.live_lookup)."
    )
    scan_p.add_argument(
        "--cve-timeout", type=int, default=None,
        help="Per-request HTTP timeout in seconds for live NVD API lookups (default: from config, 30s)."
    )
    scan_p.add_argument(
        "--profile", type=str, default=None,
        help="How hard to lean on the network: safe (default, gentle), standard, or fast "
             "(the original aggressive timing). Default: from config (scan.profile)."
    )
    scan_p.add_argument(
        "--scope", type=str, default=None,
        help="Refuse to run unless the target is entirely inside these comma-separated "
             "networks (a typo guard, e.g. --scope 192.168.10.0/24)."
    )
    scan_p.add_argument(
        "--exclude", type=str, default=None,
        help="Comma-separated IPs/CIDRs never to scan (added to scope.exclude in config)."
    )
    scan_p.add_argument(
        "--force", action="store_true",
        help="Override SANITY refusals (non-private target, oversized target, hostname). "
             "Cannot override the scope.allowed policy allowlist."
    )
    scan_p.add_argument(
        "--dry-run", action="store_true",
        help="Show exactly what would be run - no packets sent, no files written."
    )
    scan_p.add_argument(
        "--include-self", action="store_true",
        help="Include this machine's own IP address(es) in the scan. By default the "
             "scanning host is auto-detected and excluded, since it usually isn't the "
             "OT asset you're trying to survey."
    )
    scan_p.add_argument(
        "--deep", "--deep-inspection", action="store_true", default=None,
        dest="deep_inspection",
        help="Enable deep active OT protocol inspection (CIP Backplane Chassis enumeration, "
             "Siemens S7comm keyswitch & SZL security levels, Modbus TCP MEI device identification). "
             "Default: from config (false by default for standard/gentle operation)."
    )

    # --- passive ---
    passive_p = subparsers.add_parser(
        "passive",
        help="Discover OT assets from a capture file (sends no packets)",
    )
    passive_p.add_argument(
        "--pcap", type=str, required=True,
        help="pcap or pcapng capture to analyse, e.g. one taken on a mirror/SPAN port."
    )
    passive_p.add_argument(
        "--config", type=str, default=None,
        help="Path to a site config.yaml overriding the bundled defaults."
    )
    passive_p.add_argument(
        "--format", type=str, default=None,
        choices=["table", "json", "csv", "html", "all"],
        help="Export format. 'table' (default) prints to the console only."
    )
    passive_p.add_argument(
        "--outfile", type=str, default=None,
        help="Base output path for exports (extension is added per format)."
    )
    passive_p.add_argument(
        "--report-name", type=str, default=None,
        help="Name the report run; written into the output directory unless a path is given."
    )
    passive_p.add_argument(
        "--no-history", action="store_true",
        help="Do not save a history snapshot for this run."
    )
    passive_p.add_argument(
        "--verbose", action="store_true",
        help="Show detailed CVE correlation output."
    )
    passive_p.add_argument(
        "--cve-live", action="store_true", default=None,
        help="Supplement local CVE correlation with a live NVD lookup (needs internet; "
             "requires 'pip install -e \".[cve-live]\"'). Set NVD_API_KEY env var for higher "
             "rate limits. Default: from config (cve.live_lookup)."
    )
    passive_p.add_argument(
        "--cve-timeout", type=int, default=None,
        help="Per-request HTTP timeout in seconds for live NVD API lookups (default: from config, 30s)."
    )
    passive_p.add_argument(
        "--compare", type=str, default=None, metavar="SNAPSHOT",
        help="Report only what changed against this snapshot (a path, a file name in "
             "output/history/, or a bare timestamp). Also feeds the HTML delta view."
    )
    passive_p.add_argument(
        "--fail-on-drift", type=str, default="none",
        choices=["none", "low", "medium", "high", "critical"],
        help="Exit 3 when drift against --compare reaches this severity (for scheduled runs)."
    )
    passive_p.add_argument(
        "--webhook", type=str, default=None, metavar="URL",
        help="POST the --compare drift verdict as JSON to this http(s) endpoint when "
             "there is any drift."
    )
    passive_p.add_argument(
        "--webhook-timeout", type=float, default=5.0, metavar="SECONDS",
        help="Timeout for the webhook POST (default: 5s)."
    )

    # --- drift ---
    drift_p = subparsers.add_parser(
        "drift",
        help="Prioritised changes between two snapshots (new devices, firmware changes, new findings)",
    )
    drift_p.add_argument(
        "--baseline", type=str, default=None,
        help="Older snapshot to compare from (path, file name, or timestamp; default: second-most-recent)"
    )
    drift_p.add_argument(
        "--latest", type=str, default=None,
        help="Newer snapshot to compare to (default: most recent)"
    )
    drift_p.add_argument(
        "--format", type=str, default="text", choices=["text", "json", "csv"],
        help="Output as text lines (default), JSON, or CSV event rows."
    )
    drift_p.add_argument(
        "--fail-on", type=str, default="none",
        choices=["none", "low", "medium", "high", "critical"],
        help="Exit 3 when drift reaches this severity (for scheduled runs / CI gates)."
    )
    drift_p.add_argument(
        "--webhook", type=str, default=None, metavar="URL",
        help="POST the drift verdict as JSON to this http(s) endpoint when there is "
             "any drift (ticketing, chat or SOAR automation)."
    )
    drift_p.add_argument(
        "--webhook-timeout", type=float, default=5.0, metavar="SECONDS",
        help="Timeout for the webhook POST (default: 5s)."
    )

    # --- diff ---
    diff_p = subparsers.add_parser("diff", help="Compare two saved scan snapshots")
    diff_p.add_argument(
        "--from", dest="from_snapshot", type=str, default=None,
        help="Path to the older snapshot (default: second-most-recent in output/history/)"
    )
    diff_p.add_argument(
        "--to", dest="to_snapshot", type=str, default=None,
        help="Path to the newer snapshot (default: most recent in output/history/)"
    )

    # --- history ---
    history_p = subparsers.add_parser("history", help="List saved scan snapshots")
    history_p.add_argument(
        "--limit", type=int, default=20,
        help="Max number of snapshots to list, most recent first (default: 20)"
    )

    # --- report ---
    report_p = subparsers.add_parser(
        "report", help="Render a detailed HTML report from a saved scan snapshot (no rescan)"
    )
    report_p.add_argument(
        "--snapshot", type=str, default=None,
        help="Snapshot to render (default: most recent in output/history/)"
    )
    report_p.add_argument(
        "--out", type=str, default=None,
        help="Where to write the HTML file (default: output/report.html)"
    )
    report_p.add_argument(
        "--no-diff", action="store_true",
        help="Don't include the 'changes since the previous scan' section."
    )

    # --- demo ---
    demo_p = subparsers.add_parser(
        "demo", help="Generate a demonstration HTML report (no network scan)"
    )
    demo_p.add_argument(
        "--out", type=str, default=None,
        help="Where to write the HTML file (default: output/demonstration_ot_recon_report.html)"
    )

    # --- tags: read-only controller tags / blocks ---
    tags_p = subparsers.add_parser(
        "tags",
        help="Read controller identity, tags, data types and blocks (read-only)",
        description=(
            "Collect controller data with read-only requests. Rockwell uses optional "
            "pycomm3 to list tags and (with --values) read current values. Siemens lists "
            "blocks and optionally reads raw bytes from non-optimized DBs."
        ),
    )
    tags_p.add_argument("target", help="Single controller IPv4 address")
    tags_p.add_argument(
        "--vendor", choices=["auto", "rockwell", "siemens"], default="auto",
        help="Controller vendor (default: auto-detect)",
    )
    tags_p.add_argument("--port", type=int, default=None,
                        help="Protocol port override (44818 for Rockwell, 102 for Siemens)")
    tags_p.add_argument("--slot", type=int, default=None,
                        help="Rockwell CPU slot (default: use the IP path directly)")
    tags_p.add_argument("--program", default="*",
                        help="Rockwell tag scope: '*' all, 'controller', or a program name")
    tags_p.add_argument("--values", action="store_true",
                        help="Read current Rockwell tag values (default: metadata only)")
    tags_p.add_argument("--max-value-tags", type=int, default=200,
                        help="Maximum number of Rockwell tags to read values for (default: 200)")
    tags_p.add_argument("--db", action="append", default=[], metavar="DB:START:LENGTH",
                        help="Siemens read-only raw DB read, e.g. --db 1:0:16 (repeatable)")
    tags_p.add_argument("--no-blocks", action="store_true",
                        help="Skip Siemens block inventory")
    tags_p.add_argument("--timeout", type=float, default=3.0,
                        help="Per-request timeout in seconds (default: 3)")
    tags_p.add_argument("--format", choices=["table", "json", "csv", "all"], default="table",
                        help="Output format (default: table)")
    tags_p.add_argument("--out", default=None,
                        help="Base output path for JSON/CSV (default: output/tags_<ip>_<timestamp>)")
    tags_p.add_argument("--config", default=None, help="Site config YAML")
    tags_p.add_argument("--scope", default=None,
                        help="Refuse unless the target is inside these comma-separated networks")
    tags_p.add_argument("--force", action="store_true",
                        help="Allow a non-private target (still exactly one IPv4 host)")

    # --- poc: lab-gated CVE PoC development harness ---
    poc_p = subparsers.add_parser(
        "poc",
        help="Scaffold and lab-run your own read-only CVE verification modules",
        description=(
            "Develop and validate CVE PoC checks in an isolated lab. This "
            "harness ships no exploit payloads; it runs YOUR module against "
            "one explicitly authorised private host, with hard safety gates "
            "and an audit trail."
        ),
    )
    poc_sub = poc_p.add_subparsers(dest="poc_command")

    poc_list = poc_sub.add_parser("list", help="List modules and validate their metadata")
    poc_list.add_argument("--dir", default=None, help="Module directory (default: from config)")
    poc_list.add_argument("--config", default=None, help="Site config YAML")

    poc_scaffold = poc_sub.add_parser("scaffold", help="Generate a module skeleton for a CVE")
    poc_scaffold.add_argument("--cve", required=True, help="CVE/advisory ID, e.g. CVE-2025-11044")
    poc_scaffold.add_argument("--out", default=None, help="Output directory (default: from config)")
    poc_scaffold.add_argument("--vendor", default=None, help="Vendor for the module metadata")
    poc_scaffold.add_argument("--title", default=None, help="Human-readable module name")
    poc_scaffold.add_argument("--config", default=None, help="Site config YAML")

    poc_assess = poc_sub.add_parser(
        "assess", help="Statically assess a CVE against a host JSON (no traffic)"
    )
    poc_assess.add_argument("--cve", required=True, help="CVE/advisory ID")
    poc_assess.add_argument(
        "--host", required=True,
        help="Path to a host JSON object, a scan snapshot, or inline JSON"
    )
    poc_assess.add_argument(
        "--ip", default=None,
        help="When --host is a multi-host snapshot, select this host IP"
    )
    poc_assess.add_argument("--config", default=None, help="Site config YAML")

    poc_validate = poc_sub.add_parser(
        "validate", help="Run a module against one authorised private lab host"
    )
    poc_validate.add_argument("--module", required=True, help="Path to the module .py")
    poc_validate.add_argument("--target", required=True, help="Single private lab IPv4 address")
    poc_validate.add_argument("--cve", default=None, help="Expected CVE (must match META)")
    poc_validate.add_argument("--context", default=None, help="Host JSON file passed to check()")
    poc_validate.add_argument("--timeout", type=int, default=None, help="Override the module timeout")
    poc_validate.add_argument("--config", default=None, help="Site config YAML")
    poc_validate.add_argument(
        "--lab", action="store_true",
        help="Confirm the target is an isolated lab / maintenance-window device"
    )
    poc_validate.add_argument(
        "--authorized", action="store_true",
        help="Confirm you are authorised to test the target"
    )
    poc_validate.add_argument(
        "--allow-destructive", action="store_true",
        help="Allow a module that declares safety.destructive = True (disposable lab only)"
    )

    return parser


def _local_iso():
    return datetime.now().astimezone().isoformat(timespec="seconds")


# Backwards compatibility alias
_utcnow_iso = _local_iso


def _unique_path(path: Path) -> Path:
    """Ensure path does not overwrite an existing file by appending _1, _2, etc."""
    if not path.exists():
        return path
    parent = path.parent
    stem = path.stem
    suffix = path.suffix
    counter = 1
    while True:
        candidate = parent / f"{stem}_{counter}{suffix}"
        if not candidate.exists():
            return candidate
        counter += 1


def _resolve_output_base(base: Path, extensions: tuple[str, ...]) -> Path:
    """If any file with `base.<ext>` already exists, find base_1, base_2, etc.
    so all output formats for this scan share the exact same stem without overwriting."""
    parent = base.parent
    stem = base.stem if base.suffix in extensions else (base.name if not base.suffix else base.stem)
    base_candidate = parent / stem

    if not any((base_candidate.with_suffix(ext)).exists() for ext in extensions):
        return base_candidate

    counter = 1
    while True:
        candidate = parent / f"{stem}_{counter}"
        if not any((candidate.with_suffix(ext)).exists() for ext in extensions):
            return candidate
        counter += 1


def _open_audit(config, prefix="scan"):
    """Start the per-scan audit log. Returns its path, or None if disabled.

    If auditing is enabled but the log can't be created, the scan is
    REFUSED rather than run unaudited - for a safety feature, failing
    open would be worse than stopping."""

    if not config.get("audit", {}).get("enabled", True):
        return None

    ts = datetime.now().astimezone().strftime("%Y%m%d_%H%M%S")
    path = AUDIT_DIR / f"{prefix}_{ts}.jsonl"

    try:
        runner.configure(path)
    except OSError as e:
        print(f"[-] Cannot write the audit log ({path}): {e}")
        print("    Refusing to scan unaudited. Fix the path, or set audit.enabled: false in config.")
        raise SystemExit(2)

    return path


def _refuse(config, args, reason):
    """Report a refused scan: message, audit entry, non-zero exit."""
    print(f"[-] Scan refused: {reason}")

    if not args.dry_run:
        _open_audit(config)
        runner.log_event("refused", target=args.target, reason=reason,
                         user=runner.current_user(), argv=sys.argv[1:])
        runner.reset()

    raise SystemExit(2)


def _diff_against_previous(data):
    """(diff, previous_timestamp) vs the most recent saved snapshot, or
    (None, None) if there isn't a usable one."""
    try:
        snapshots = history.list_snapshots()
        if not snapshots:
            return None, None
        prev = history.load_snapshot(snapshots[-1])
        return history.diff_snapshots(prev["hosts"], data), prev.get("timestamp")
    except Exception:
        return None, None


def run_scan(args):
    config = load_config(args.config)

    # --- scan profile (CLI > explicit config value > profile) ---
    try:
        settings = profiles.resolve(config, cli_profile=args.profile, cli_workers=args.workers)
    except ValueError as e:
        print(f"[-] {e}")
        raise SystemExit(2)

    out_format = args.format or config["output"]["format"]
    outfile = args.outfile or config["output"]["outfile"]

    cve_config = dict(config["cve"])
    if args.cve_live is not None:
        cve_config["live_lookup"] = args.cve_live
    if getattr(args, "cve_timeout", None) is not None:
        cve_config["request_timeout"] = args.cve_timeout

    exclude_self = config["scan"]["exclude_self"] and not args.include_self

    # --- guardrails: validated BEFORE any packet is sent ---
    scope_cfg = config["scope"]
    exclude = guardrails.split_list(scope_cfg.get("exclude")) + guardrails.split_list(args.exclude)

    try:
        scope_info = guardrails.check_target(
            args.target,
            allowed=scope_cfg.get("allowed"),
            cli_scope=args.scope,
            max_addresses=scope_cfg.get("max_addresses", guardrails.DEFAULT_MAX_ADDRESSES),
            force=args.force,
        )
        guardrails.parse_exclusions(exclude)
    except guardrails.ScopeError as e:
        _refuse(config, args, str(e))

    tcp_pacing = profiles.pacing_args(settings, "tcp")
    udp_pacing = profiles.pacing_args(settings, "udp")

    deep_mode = bool(args.deep_inspection) if getattr(args, "deep_inspection", None) is not None else bool(config.get("scan", {}).get("deep_inspection", False))

    # --- dry run: show the plan, touch nothing ---
    if args.dry_run:
        from ot_recon.core.netutils import get_local_ips
        local_ips = get_local_ips() if exclude_self else set()
        steps = plan.build_plan(
            args.target, settings, config, exclude, args.udp, local_ips,
            cve_config.get("live_lookup"),
            config["scan"]["tcp_ports"], config["scan"]["udp_ports"],
            deep_inspection=deep_mode,
        )
        print(plan.format_plan(steps, settings, scope_info, exclude, local_ips))
        return

    audit_path = _open_audit(config)

    try:
        started = _local_iso()
        runner.log_event(
            "scan_start", tool_version=__version__, user=runner.current_user(),
            target=args.target, profile=settings["name"], settings=settings,
            scope=scope_info, excluded=exclude, argv=sys.argv[1:],
            udp=bool(args.udp), cve_live=bool(cve_config.get("live_lookup")),
            deep_inspection=deep_mode,
        )

        for note in scope_info["overridden"]:
            print(f"[!] Guardrail overridden with --force: {note}")
        print(f"[+] Scan profile: {settings['name']} - {settings.get('description', '')}")
        if deep_mode:
            print("[+] Deep OT Protocol Inspection enabled (CIP Backplane, S7comm SZL, Modbus MEI)")

        # Start from a clean slate so this run can only ever see its own output.
        clear_artifacts()
        nmap_version = get_nmap_version()

        hosts = discover_hosts(
            args.target, args.verbose, exclude_self=exclude_self,
            pacing=tcp_pacing, exclude=exclude,
        )
        scan_live_hosts(
            hosts, args.verbose, udp=args.udp,
            tcp_ports=config["scan"]["tcp_ports"],
            udp_ports=config["scan"]["udp_ports"],
            pacing=tcp_pacing, udp_pacing=udp_pacing,
        )

        data = parse_results()
        # Only hosts discovered THIS run may enter the pipeline - the
        # fingerprinter actively probes everything it is handed.
        discovered = set(hosts)
        data = [h for h in data if h["ip"] in discovered]

        data = enrich(data)
        data = fingerprint(
            data, args.verbose, workers=settings["workers"],
            script_timeout=settings["nmap_script_timeout"],
            pacing=tcp_pacing, version_intensity=settings.get("version_intensity"),
            deep_inspection=deep_mode,
        )
        data = classify(data)
        data = assess_risk(data, cve_config=cve_config, verbose=args.verbose)
        # Static, traffic-free applicability verdicts for every curated CVE
        # rule that mentions this host's vendor. Attached to the host so it
        # lands in JSON/HTML/history without changing the risk engine.
        data = applicability.annotate(data)

        scan_ctx = {
            "tool_version": __version__,
            "nmap_version": nmap_version,
            "operator": runner.current_user(),
            "target": args.target,
            "started": started,
            "finished": _local_iso(),
            "deep_inspection": deep_mode,
            "profile": {
                "name": settings["name"],
                "description": settings.get("description", ""),
                "settings": {k: settings.get(k) for k in (
                    "tcp_timing", "udp_timing", "scan_delay", "max_retries",
                    "version_intensity", "workers", "nmap_script_timeout")},
            },
            "tcp_ports": config["scan"]["tcp_ports"],
            "udp_ports": config["scan"]["udp_ports"],
            "udp_scanned": bool(args.udp),
            "cve_live": bool(cve_config.get("live_lookup")),
            "exclude_self": bool(exclude_self),
            "excluded": exclude,
            "scope": scope_info,
            "hosts_discovered": len(hosts),
            "commands_run": runner.command_count(),
            "audit_log": str(audit_path) if audit_path else None,
        }
        coverage.annotate(data, scan_ctx)

        # Active scans only prove what this workstation could reach; a capture
        # is what shows real device-to-device conversations. Cross-zone flows
        # are therefore limited to paths the scan itself traversed.
        policy = zones.load_policy(config)
        if policy:
            zones.annotate(data, scan_ctx, policy, flows=_reachability_flows(data, policy))

        # Console table is always shown, regardless of --format, so the
        # operator always gets immediate feedback even when exporting.
        generate_report(data)
        print_coverage_summary(data, scan_ctx)

        _export(data, scan_ctx, out_format, args, outfile,
                keep_snapshots=config["output"].get("keep_snapshots"))

        runner.log_event(
            "scan_end", hosts_discovered=len(hosts), hosts_reported=len(data),
            commands_run=runner.command_count(),
        )
        if audit_path:
            print(f"[+] Audit log: {audit_path}")
    finally:
        runner.reset()


def _reachability_flows(data, policy):
    """Cross-zone paths an active scan actually proved.

    The scan is itself traffic: this workstation reached every port it reports
    open. When the scanner sits in a declared zone, each open port on a host in
    a different zone is a real boundary crossing that the conduit model either
    permits or does not. When the scanner is outside every zone nothing was
    observed worth judging, so no flows are invented.
    """

    sources = [
        ip for ip in get_local_ips()
        if zones.zone_of(ip, policy) is not None
    ]

    if not sources:
        return []

    flows = []

    for host in data:
        for port in host.get("ports") or []:
            if port.get("state") != "open":
                continue

            for src in sorted(sources):
                transport = port.get("transport") or "tcp"
                flows.append({
                    "src": src,
                    "dst": host.get("ip"),
                    "port": port.get("port"),
                    "transport": transport,
                    "packets": 1,
                    "evidence": (
                        f"scanning host {src} reached "
                        f"{host.get('ip')}:{port.get('port')}/{transport}"
                    ),
                })

    return flows


def _diff_against(path, data):
    """(diff, baseline timestamp) against one saved snapshot."""

    snapshot = history.load_snapshot(path)

    return history.diff_snapshots(snapshot.get("hosts", []), data), snapshot.get("timestamp")


def _deliver_drift_alert(result, args, baseline_ts=None, host_count=None):
    """Post the drift verdict to --webhook, if one was given. Never changes exit codes."""

    url = getattr(args, "webhook", None)
    if not url:
        return

    sent, detail = alerting.deliver_drift(
        url, result, baseline_ts=baseline_ts, host_count=host_count,
        timeout=getattr(args, "webhook_timeout", 5),
    )

    # Keep stdout byte-clean for json/csv consumers; the confirmation is context.
    stream = (
        sys.stderr if getattr(args, "format", "text") in ("json", "csv") else sys.stdout
    )

    if sent:
        print(f"[+] Drift webhook delivered ({detail})", file=stream)
    elif detail == "no drift events":
        print("[i] No drift events this run: webhook not sent.", file=stream)
    else:
        print(f"[-] Drift webhook failed: {detail}", file=sys.stderr)


def _report_drift(baseline_path, data, args):
    """Print what changed against an explicit baseline, and honour --fail-on-drift."""

    try:
        diff, baseline_ts = _diff_against(baseline_path, data)
    except (OSError, ValueError) as e:
        print(f"[-] Could not compare against {baseline_path}: {e}")
        return

    result = drift.analyse(diff, data)

    print(f"[+] Drift since {baseline_ts or baseline_path.name}:")

    for line in drift.format_lines(result):
        print(line)

    _deliver_drift_alert(result, args, baseline_ts=baseline_ts, host_count=len(data))

    if drift.at_least(result, getattr(args, "fail_on_drift", "none")):
        raise SystemExit(3)


def run_drift(args):
    """Show only what changed between two snapshots, worst change first."""

    snapshots = history.list_snapshots()

    try:
        if args.baseline:
            baseline_path = history.find_snapshot(args.baseline)
        elif len(snapshots) >= 2:
            baseline_path = snapshots[-2]
        else:
            print(
                "[-] Need at least 2 saved snapshots to compare "
                f"(found {len(snapshots)}). Run 'ot-recon scan' twice, or pass --baseline."
            )
            raise SystemExit(1)

        latest_path = history.find_snapshot(args.latest) if args.latest else snapshots[-1]
    except FileNotFoundError as e:
        print(f"[-] {e}")
        raise SystemExit(2)

    try:
        old_snapshot = history.load_snapshot(baseline_path)
        new_snapshot = history.load_snapshot(latest_path)
    except (OSError, ValueError) as e:
        print(f"[-] Could not read snapshot: {e}")
        raise SystemExit(2)

    old_hosts = old_snapshot.get("hosts", [])
    new_hosts = new_snapshot.get("hosts", [])

    diff = history.diff_snapshots(old_hosts, new_hosts)
    result = drift.analyse(diff, new_hosts)

    # Human context goes to stderr for machine-readable formats so a pipe or a
    # CI annotation never has to strip it back out.
    context_stream = sys.stderr if args.format in ("json", "csv") else sys.stdout

    print(
        f"[+] Baseline: {old_snapshot.get('timestamp', baseline_path.name)} "
        f"({len(old_hosts)} host(s))",
        file=context_stream,
    )
    print(
        f"[+] Latest:   {new_snapshot.get('timestamp', latest_path.name)} "
        f"({len(new_hosts)} host(s))",
        file=context_stream,
    )

    if args.format == "json":
        print(json.dumps(result, indent=2, default=str))
    elif args.format == "csv":
        print(alerting.events_csv(result["events"]), end="")
    else:
        for line in drift.format_lines(result):
            print(line)

    _deliver_drift_alert(
        result, args, baseline_ts=old_snapshot.get("timestamp"), host_count=len(new_hosts),
    )

    if drift.at_least(result, args.fail_on):
        raise SystemExit(3)


def _export(data, scan_ctx, out_format, args, outfile=None, keep_snapshots=None):
    """Write JSON/CSV/HTML and the history snapshot, for any pipeline source."""

    report_ts = datetime.now().astimezone().strftime("%Y%m%d_%H%M%S")
    report_name = getattr(args, "report_name", None)

    if report_name:
        r_path = Path(report_name)
        base = r_path if r_path.parent != Path(".") else OUTPUT_DIR / r_path.name
    elif outfile:
        base = Path(outfile)
    else:
        base = OUTPUT_DIR / f"report_{report_ts}"

    active_exts = []
    if out_format in ("json", "all"):
        active_exts.append(".json")
    if out_format in ("csv", "all"):
        active_exts.append(".csv")
    if out_format in ("html", "all"):
        active_exts.append(".html")

    if active_exts:
        base = _resolve_output_base(base, tuple(active_exts))

    base.parent.mkdir(parents=True, exist_ok=True)

    if out_format in ("json", "all"):
        export_json(data, base.with_suffix(".json"), scan=scan_ctx)

    if out_format in ("csv", "all"):
        export_csv(data, base.with_suffix(".csv"))

    baseline_path = None
    compare = getattr(args, "compare", None)

    if compare:
        try:
            baseline_path = history.find_snapshot(compare)
        except FileNotFoundError as e:
            print(f"[-] {e}")

    if out_format in ("html", "all"):
        if baseline_path:
            diff, prev_ts = _diff_against(baseline_path, data)
        else:
            diff, prev_ts = _diff_against_previous(data)
        export_html(data, base.with_suffix(".html"), scan_ctx=scan_ctx,
                    diff=diff, previous_timestamp=prev_ts)

    if not getattr(args, "no_history", False):
        history.save_snapshot(data, meta=scan_ctx, keep=keep_snapshots)

    if baseline_path:
        _report_drift(baseline_path, data, args)


def run_passive(args):
    """Analyse a capture file. Sends nothing; the active scan is untouched."""

    config = load_config(args.config)
    cve_config = dict(config.get("cve", {}))
    if getattr(args, "cve_live", None) is not None:
        cve_config["live_lookup"] = args.cve_live
    if getattr(args, "cve_timeout", None) is not None:
        cve_config["request_timeout"] = args.cve_timeout
    scope = config.get("scope", {}).get("allowed") or None

    capture = Path(args.pcap)

    if not capture.is_file():
        print(f"[-] Capture file not found: {capture}")
        raise SystemExit(2)

    started = _local_iso()
    print(f"[+] Passive discovery: {capture}")
    print("[+] No packets are sent - this reads traffic that was already captured")

    counted = 0

    def _counting_packets():
        nonlocal counted
        for packet in packets:
            counted += 1
            yield packet

    try:
        packets = pcap.read_packets(capture)
        capture = passive.capture(_counting_packets(), scope=scope)
        data = capture["hosts"]
    except pcap.PcapError as e:
        print(f"[-] {e}")
        raise SystemExit(2)

    if not data:
        print(f"[-] {counted} packet(s) read, no hosts found.")
        print("    Passive mode needs a copy of segment traffic (mirror/SPAN port "
              "or a tap); a capture taken on the analysis host only shows itself.")
        raise SystemExit(1)

    print(f"[+] {counted} packet(s) analysed, {len(data)} host(s) observed")

    data = enrich(data)
    data = classify(data)
    data = assess_risk(data, cve_config=cve_config, verbose=getattr(args, "verbose", False))
    data = applicability.annotate(data)

    summary = passive.capture_summary(counted, data)
    tcp_ports = sorted({p["port"] for h in data for p in h["ports"] if p.get("transport") == "tcp"})
    udp_ports = sorted({p["port"] for h in data for p in h["ports"] if p.get("transport") == "udp"})

    scan_ctx = {
        "tool_version": __version__,
        "nmap_version": None,
        "operator": runner.current_user(),
        "target": str(capture),
        "mode": "passive",
        "started": started,
        "finished": _local_iso(),
        "deep_inspection": False,
        "profile": {
            "name": "passive",
            "description": "Read-only analysis of captured traffic",
            "settings": {},
        },
        "tcp_ports": tcp_ports,
        "udp_ports": udp_ports,
        "udp_scanned": True,
        "cve_live": bool(cve_config.get("live_lookup")),
        "exclude_self": False,
        "excluded": [],
        "scope": {"allowed": scope} if scope else None,
        "hosts_discovered": len(data),
        "commands_run": 0,
        "audit_log": None,
        "passive": summary,
    }

    coverage.annotate(data, scan_ctx)

    policy = zones.load_policy(config)
    if policy:
        zones.annotate(data, scan_ctx, policy, flows=capture.get("flows"))

    generate_report(data)
    print_coverage_summary(data, scan_ctx)
    print_segmentation_summary(data, scan_ctx)

    out_format = args.format or config["output"]["format"]
    outfile = args.outfile or config["output"]["outfile"]

    _export(data, scan_ctx, out_format, args, outfile,
            keep_snapshots=config["output"].get("keep_snapshots"))


def run_demo(args):
    """Render the demonstration HTML report from synthetic data. Sends nothing."""

    path, hosts, _scan_ctx = demo.generate_demo_report(getattr(args, "out", None))
    print(f"[+] Demonstration report written to {path} ({len(hosts)} synthetic asset(s))")


def run_report(args):
    snapshots = history.list_snapshots()

    if args.snapshot:
        path = Path(args.snapshot)
    elif snapshots:
        path = snapshots[-1]
    else:
        print("[-] No saved snapshots yet. Run 'ot-recon scan <target>' first.")
        return

    try:
        snap = history.load_snapshot(path)
    except FileNotFoundError:
        print(f"[-] Snapshot file not found: {path}")
        return
    except ValueError as e:
        print(f"[-] Snapshot is not valid JSON ({path}): {e}")
        return

    hosts = snap.get("hosts", [])
    scan_ctx = snap.get("scan")

    diff = prev_ts = None
    if not args.no_diff:
        try:
            idx = [s.resolve() for s in snapshots].index(path.resolve())
        except ValueError:
            idx = -1
        if idx > 0:
            try:
                prev = history.load_snapshot(snapshots[idx - 1])
                diff = history.diff_snapshots(prev["hosts"], hosts)
                prev_ts = prev.get("timestamp")
            except Exception:
                diff = None

    out = _unique_path(Path(args.out) if args.out else OUTPUT_DIR / "report.html")
    out.parent.mkdir(parents=True, exist_ok=True)

    export_html(hosts, out, scan_ctx=scan_ctx, diff=diff,
                previous_timestamp=prev_ts, snapshot_timestamp=snap.get("timestamp"))


def run_diff(args):
    if args.from_snapshot and args.to_snapshot:
        old_path, new_path = Path(args.from_snapshot), Path(args.to_snapshot)
    else:
        snapshots = history.list_snapshots()

        if len(snapshots) < 2:
            print(
                "[-] Need at least 2 saved snapshots to diff "
                f"(found {len(snapshots)} in output/history/). Run 'ot-recon scan' at least twice first."
            )
            return

        old_path, new_path = snapshots[-2], snapshots[-1]

    try:
        old_snap = history.load_snapshot(old_path)
        new_snap = history.load_snapshot(new_path)
    except FileNotFoundError as e:
        print(f"[-] Snapshot file not found: {e}")
        return

    diff = history.diff_snapshots(old_snap["hosts"], new_snap["hosts"])
    generate_diff_report(diff, old_snap.get("timestamp"), new_snap.get("timestamp"))


def run_history(args):
    snapshots = history.list_snapshots()

    if not snapshots:
        print("[-] No saved snapshots yet. Run 'ot-recon scan <target>' first.")
        return

    print(f"[+] {len(snapshots)} snapshot(s) found (showing up to {args.limit}, most recent first):\n")

    for path in list(reversed(snapshots))[:args.limit]:
        snap = history.load_snapshot(path)
        ts = snap.get("timestamp", path.stem)
        count = snap.get("host_count", len(snap.get("hosts", [])))
        high_sev_hosts = sum(
            1 for h in snap.get("hosts", [])
            if h.get("risk_severity") in ("Critical", "High")
        )
        print(f"  {ts}  |  {count} host(s)  |  {high_sev_hosts} Critical/High  |  {path}")


def _poc_dir(config):
    from pathlib import Path

    raw = (config.get("poc") or {}).get("directory") or "pocs"
    path = Path(raw)
    return path if path.is_absolute() else PROJECT_ROOT / path


def _load_json_arg(value):
    """Accept either a path to a JSON file or an inline JSON value."""
    import json
    from pathlib import Path

    text = str(value).strip()

    if text.startswith("{") or text.startswith("["):
        return json.loads(text)

    path = Path(text)
    if not path.is_file():
        raise FileNotFoundError(text)

    return json.loads(path.read_text(encoding="utf-8"))


def _select_host(loaded, ip=None):
    """Normalize a host object, a scan snapshot, or a list of hosts into one
    host dict. Raises ValueError when the choice is ambiguous or missing."""

    if isinstance(loaded, dict) and isinstance(loaded.get("hosts"), list):
        hosts = loaded["hosts"]
    elif isinstance(loaded, list):
        hosts = loaded
    elif isinstance(loaded, dict):
        return loaded
    else:
        raise ValueError("expected a host object, snapshot, or list of hosts")

    if ip:
        matches = [
            h for h in hosts
            if isinstance(h, dict) and str(h.get("ip")) == str(ip)
        ]
        if not matches:
            raise ValueError(f"no host with ip {ip!r} in the supplied snapshot/list")
        return matches[0]

    if len(hosts) == 1 and isinstance(hosts[0], dict):
        return hosts[0]

    raise ValueError("multiple hosts found; pass --ip to choose one")


def run_tags(args):
    """Read controller tags/blocks with read-only requests."""
    import ipaddress

    from ot_recon.core import tags

    config = load_config(getattr(args, "config", None))

    try:
        addr = ipaddress.IPv4Address(str(args.target).strip())
    except ValueError:
        print("[-] tags needs one IPv4 address (no subnet or hostname).")
        raise SystemExit(2)

    scope_cfg = config.get("scope") or {}
    try:
        guardrails.check_target(
            str(addr),
            allowed=scope_cfg.get("allowed") or None,
            cli_scope=getattr(args, "scope", None),
            max_addresses=1,
            force=getattr(args, "force", False),
        )
        excludes = guardrails.parse_exclusions(scope_cfg.get("exclude"))
        if any(addr in net for net in excludes):
            print(f"[-] {addr} is in the configured exclude list.")
            raise SystemExit(2)
    except guardrails.ScopeError as e:
        print(f"[-] {e}")
        raise SystemExit(2)

    db_reads = []
    for spec in getattr(args, "db", None) or []:
        try:
            db_reads.append(tags.parse_db_spec(spec))
        except ValueError as e:
            print(f"[-] {e}")
            raise SystemExit(2)

    _open_audit(config, prefix="tags")
    runner.log_event("tags_start", target=str(addr), vendor=args.vendor,
                     values=bool(args.values), db=list(getattr(args, "db", None) or []))
    try:
        vendor = args.vendor
        if vendor == "auto":
            vendor, _ = tags.detect_vendor(str(addr), timeout=args.timeout)
            if not vendor:
                print(f"[-] No readable Siemens S7 or Rockwell EtherNet/IP identity from {addr}.")
                raise SystemExit(1)

        if vendor == "rockwell":
            port = args.port or 44818
            result = tags.read_rockwell(
                str(addr), port=port, slot=args.slot, program=args.program,
                values=args.values, timeout=args.timeout,
                max_value_tags=args.max_value_tags,
            )
        else:
            port = args.port or 102
            result = tags.read_siemens(
                str(addr), port=port, timeout=args.timeout,
                db_reads=db_reads, include_blocks=not args.no_blocks,
            )

        runner.log_event("tags_result", target=str(addr), vendor=result.get("vendor"),
                         summary=result.get("summary"), warnings=result.get("warnings"))
    except tags.TagsError as e:
        runner.log_event("tags_error", target=str(addr), error=str(e))
        print(f"[-] {e}")
        raise SystemExit(2)
    finally:
        runner.reset()

    out_fmt = args.format
    if args.out and out_fmt == "table":
        out_fmt = "json"

    if out_fmt == "table":
        print(tags.format_result(result))
        return

    ts = datetime.now().astimezone().strftime("%Y%m%d_%H%M%S")
    base = Path(args.out) if args.out else OUTPUT_DIR / f"tags_{str(addr).replace('.', '_')}_{ts}"
    base.parent.mkdir(parents=True, exist_ok=True)
    written = []
    if out_fmt in ("json", "all"):
        path = base.with_suffix(".json")
        path.write_text(json.dumps(result, indent=2, ensure_ascii=False, default=str),
                        encoding="utf-8")
        written.append(str(path))
    if out_fmt in ("csv", "all"):
        path = base.with_suffix(".csv")
        path.write_text(tags.result_to_csv(result), encoding="utf-8")
        written.append(str(path))
    for path in written:
        print(f"[+] Wrote {path}")
    if out_fmt == "all":
        print(tags.format_result(result))


def run_poc_command(args):
    """Dispatch `ot-recon poc ...` (list / scaffold / assess / validate)."""

    import json

    from ot_recon.core import poc

    config = load_config(getattr(args, "config", None))

    if not (config.get("poc") or {}).get("enabled", True):
        print("[-] The PoC harness is disabled (poc.enabled: false in config).")
        return

    cmd = getattr(args, "poc_command", None)

    if cmd == "list":
        directory = args.dir or _poc_dir(config)
        entries = poc.list_pocs(directory)

        if not entries:
            print(f"[*] No PoC modules found in {directory}")
            return

        for entry in entries:
            meta = entry["meta"] or {}
            cve = meta.get("cve", "?")
            name = meta.get("name") or entry["name"]
            destructive = (meta.get("safety") or {}).get("destructive", False)
            flag = "  [DESTRUCTIVE]" if destructive else ""
            status = "ok" if not entry["errors"] else "INVALID"
            print(f"  {str(cve):<20} {name}{flag}  [{status}]  {entry['path']}")
            for err in entry["errors"]:
                print(f"      ! {err}")
        return

    if cmd == "scaffold":
        out = args.out or _poc_dir(config)

        try:
            path = poc.scaffold(args.cve, out_dir=out,
                                vendor=args.vendor, title=args.title)
        except FileExistsError as e:
            print(f"[-] {e}")
            raise SystemExit(2)

        print(f"[+] Wrote module scaffold: {path}")
        print("    Implement check(target, context), then run it against a lab host:")
        print(f"      ot-recon poc validate --module {path} "
              f"--target 10.0.0.5 --lab --authorized")
        return

    if cmd == "assess":
        try:
            loaded = _load_json_arg(args.host)
            host = _select_host(loaded, getattr(args, "ip", None))
        except (OSError, ValueError) as e:
            print(f"[-] {e}")
            raise SystemExit(2)

        results = applicability.assess_cve(host, args.cve)

        if not results:
            print(f"[?] No curated rule for {args.cve} in the local CVE DB.")
            return

        print(json.dumps(results, indent=2, default=str))
        for result in results:
            print(applicability.summarize(result))
        return

    if cmd == "validate":
        try:
            context = (_load_json_arg(args.context)
                       if args.context else {"target": args.target})
        except (OSError, ValueError) as e:
            print(f"[-] Could not read --context JSON: {e}")
            raise SystemExit(2)

        if not isinstance(context, dict):
            print("[-] --context JSON must be an object.")
            raise SystemExit(2)

        _open_audit(config, prefix="poc")

        try:
            result = poc.run_poc(
                args.module, args.target,
                context=context,
                timeout=args.timeout,
                lab=args.lab,
                authorized=args.authorized,
                allow_destructive=args.allow_destructive,
                expected_cve=args.cve,
            )
        finally:
            runner.reset()

        print(poc.format_result(result))

        if result.get("ok"):
            return

        raise SystemExit(2 if result.get("refused") else 1)

    print("[-] Use: ot-recon poc {list|scaffold|assess|validate} ...")


def main():
    parser = build_parser()
    args = parser.parse_args()

    # Machine-readable drift output stays byte-clean for pipes and CI.
    if not (args.command == "drift" and args.format in ("json", "csv")):
        banner()

    if args.command == "scan":
        run_scan(args)
    elif args.command == "passive":
        run_passive(args)
    elif args.command == "drift":
        run_drift(args)
    elif args.command == "diff":
        run_diff(args)
    elif args.command == "history":
        run_history(args)
    elif args.command == "report":
        run_report(args)
    elif args.command == "demo":
        run_demo(args)
    elif args.command == "tags":
        run_tags(args)
    elif args.command == "poc":
        run_poc_command(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
