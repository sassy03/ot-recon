# main.py

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

from ot_recon import __version__, sdk
from ot_recon.core.reporter import (
    generate_report, generate_diff_report, print_coverage_summary,
    print_segmentation_summary, print_alignment,
)
from ot_recon.core.paths import OUTPUT_DIR, AUDIT_DIR, PROJECT_ROOT
from ot_recon.core.config import load_config
from ot_recon.core import applicability, assets, engine, history, jobs, maintenance, remediation, reviews, runner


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


def add_review_parser(subparsers, **kwargs):
    parser = subparsers.add_parser("review", help="Manage approved baselines and decisions", **kwargs)
    parser.add_argument("action", choices=reviews.ACTIONS)
    parser.add_argument("--name", help="Baseline name without approved: prefix")
    parser.add_argument("--snapshot", help="Explicit snapshot for approve, ack or reopen")
    parser.add_argument("--note", help="Required for changes. Include reason or ticket")
    parser.add_argument("--start", help="Window start with UTC offset (inclusive)")
    parser.add_argument("--end", help="Window end with UTC offset (exclusive)")
    parser.add_argument("--ip", help="Optional window restriction to one address")
    parser.add_argument("--kind", help="Optional window restriction to one drift kind")
    parser.add_argument("--window-id", type=int, help="Window ID to cancel")
    parser.add_argument("--event", help="Event ID for ack or reopen")


def build_parser(*, parser_class=argparse.ArgumentParser):
    parser = parser_class(
        prog="ot-recon",
        description="OT Network Recon Tool (Safe & OT-aware)",
        epilog=f"Author: Abhinav | Version: v{__version__}"
    )
    parser.add_argument("--version", action="version", version=f"ot-recon v{__version__}")

    return register_commands(parser)


DRIFT_THRESHOLDS = ("none", "low", "medium", "high", "critical")


def register_commands(parser):
    """One argument contract for argparse, Gooey and the local web API."""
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
        "--format", choices=["table", "json", "csv", "html", "pdf", "all"], default=None,
        help="Output format(s). 'table' prints to console; 'json'/'csv'/'html'/'pdf'/'all' "
             "write files. PDF is opt-in and excluded from all. Default from config."
    )
    scan_p.add_argument(
        "--report-name", type=str, default=None,
        help="Custom filename for exported report(s) without extension (saved under output/<name>.<ext>). "
             "Default: timestamped name (output/report_YYYYMMDD_HHMMSS.<ext>)."
    )
    scan_p.add_argument(
        "--outfile", type=str, default=None,
        help="Base path/name for exported report file(s) (extension is added "
             "automatically). --report-name takes precedence when both are supplied."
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
        help="Compare with approved:NAME or a snapshot (a path, a file name in "
             "output/history/, or a bare timestamp). Also feeds the HTML delta view."
    )
    scan_p.add_argument(
        "--fail-on-drift", type=str, default="none",
        choices=DRIFT_THRESHOLDS,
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
        help="Supplement local CVE correlation with cache-first NVD lookup (needs internet; "
             "requires 'pip install -e \".[cve-live]\"'). Set NVD_API_KEY env var for higher "
             "rate limits. Default: from config (cve.live_lookup)."
    )
    scan_p.add_argument(
        "--cve-refresh", action="store_true",
        help="Enable NVD and bypass previously cached results for this run."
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

    scan_p.add_argument(
        "--snmp-inventory", metavar="FILE",
        help="Attach existing SNMP monitoring records from local JSON by IP. No additional requests."
    )

    # --- passive ---
    passive_p = subparsers.add_parser(
        "passive",
        help="Read a capture without device probes (optional NVD uses internet)",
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
        choices=["table", "json", "csv", "html", "pdf", "all"],
        help="Export format. PDF is opt-in and excluded from all."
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
        help="Supplement local CVE correlation with cache-first NVD lookup (needs internet; "
             "requires 'pip install -e \".[cve-live]\"'). Set NVD_API_KEY env var for higher "
             "rate limits. Default: from config (cve.live_lookup)."
    )
    passive_p.add_argument(
        "--cve-refresh", action="store_true",
        help="Enable NVD and bypass previously cached results for this run."
    )
    passive_p.add_argument(
        "--cve-timeout", type=int, default=None,
        help="Per-request HTTP timeout in seconds for live NVD API lookups (default: from config, 30s)."
    )
    passive_p.add_argument(
        "--compare", type=str, default=None, metavar="SNAPSHOT",
        help="Compare with approved:NAME or a snapshot (a path, a file name in "
             "output/history/, or a bare timestamp). Also feeds the HTML delta view."
    )
    passive_p.add_argument(
        "--fail-on-drift", type=str, default="none",
        choices=DRIFT_THRESHOLDS,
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

    bundle = subparsers.add_parser("evidence", help="Package or verify local evidence")
    bundle.add_argument("action", choices=("pack", "verify"))
    bundle.add_argument("--snapshot", help="Snapshot path or archive name to pack")
    bundle.add_argument("--out", help="New ZIP file")
    bundle.add_argument("--capture", help="Optional original capture matching the snapshot digest")
    bundle.add_argument("--bundle", help="ZIP file to verify")
    bundle.add_argument("--sha256", help="Expected whole-file digest from a trusted record")

    asset = subparsers.add_parser("assets", help="Manage the offline asset registry")
    asset.add_argument("action", choices=assets.ACTIONS)
    asset.add_argument("--site", default="default", help="Isolated site namespace")
    asset.add_argument("--id", help="Asset identifier, e.g. ASSET-000001")
    asset.add_argument("--snapshot", help="Saved snapshot to reconcile")
    asset.add_argument("--observation", type=int, help="Observation number to decide")
    asset.add_argument("--out", help="New local file for timeline, export or dossier (.html or .pdf)")
    asset.add_argument("--reference", help="Engineering document reference to record as plain text")
    asset.add_argument("--dossier-format", choices=["auto", "html", "pdf"], default="auto",
                       help="Auto uses the --out extension or returns JSON. HTML and PDF default to the output folder.")
    asset.add_argument("--format", choices=sdk.FORMATS, default="inventory")
    asset.add_argument("--mapping", help="Optional JSON CMDB profile")
    asset.add_argument("--keep", type=int, help="Keep N recent site snapshots uncompressed")
    asset.add_argument("--run", type=int, help="Archived site run number")
    asset.add_argument("--name", help="Site-specific baseline name")
    asset.add_argument("--bundle", help="Offline evidence ZIP to import")
    asset.add_argument("--sha256", help="Trusted archive digest for import")
    asset.add_argument("--level", choices=remediation.LEVELS, help="Operational criticality")
    asset.add_argument("--finding", help="Finding ID from assets risks")
    asset.add_argument("--state", choices=remediation.STATES)
    asset.add_argument("--owner", help="Remediation owner")
    asset.add_argument("--until", help="Expiry with UTC offset for acceptance")
    asset.add_argument("--due", help="Optional remediation deadline with UTC offset for planned, controlled or pending work")
    asset.add_argument("--note", help="Reason or ticket for operator decisions")
    add_review_parser(subparsers)

    # --- drift ---
    drift_p = subparsers.add_parser(
        "drift",
        help="Prioritised changes between two snapshots (new devices, firmware changes, new findings)",
    )
    drift_p.add_argument(
        "--baseline", type=str, default=None,
        help="Older snapshot or approved:NAME (path, file name, or timestamp; default: second-most-recent)"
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
        choices=DRIFT_THRESHOLDS,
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

    from ot_recon.core.monitor import DURATION, INTERVAL
    monitor = subparsers.add_parser("monitor", help="Watch local network counters independently")
    monitor.add_argument("--interface", help="Exact adapter name. Omit to list local adapters.")
    monitor.add_argument("--interval", type=int, default=INTERVAL, help="Sampling interval in seconds (1-60)")
    monitor.add_argument("--duration", type=int, default=DURATION, help="Seconds to monitor (0 until stopped)")

    storage_p = subparsers.add_parser("storage", help="Inspect storage, recover staging files or check backups")
    storage_p.add_argument("--operation", choices=maintenance.OPERATIONS, default="status", help="Storage action")
    storage_p.add_argument("--backup-id", help="Backup ID for restore verification")

    # --- history ---
    history_p = subparsers.add_parser("history", help="List saved scan snapshots")
    history_p.add_argument(
        "--limit", type=int, default=20,
        help="Max snapshots to list or playback frames (2-30 for playback, default: 20)"
    )

    history_p.add_argument("--playback", help="Last recorded snapshot for playback (JSON or --out HTML)")
    history_p.add_argument("--against", help="Optional earlier recording for a two-frame playback")
    history_p.add_argument("--topology", help="Export a recorded snapshot as interactive HTML with --out")
    history_p.add_argument("--communications", help="Read directional communication evidence from one snapshot as JSON")
    history_p.add_argument("--migrate", help="Copy a snapshot to the current schema without changing the source")
    history_p.add_argument("--out", help="New JSON file for --migrate or HTML for --topology or --playback (must not exist)")

    # --- report ---
    report_p = subparsers.add_parser(
        "report", help="Render HTML or PDF reports from a saved scan snapshot (no rescan)"
    )
    report_p.add_argument(
        "--snapshot", type=str, default=None,
        help="Snapshot to render (default: most recent in output/history/)"
    )
    report_p.add_argument("--format", choices=["html", "pdf"], default="html",
                          help="Engineering and executive reports. PDF requires the pdf extra and Chromium.")
    report_p.add_argument(
        "--out", type=str, default=None,
        help="Engineering report path. PDF uses .pdf (default: output/report.html)"
    )
    report_p.add_argument(
        "--no-diff", action="store_true",
        help="Don't include the 'changes since the previous scan' section."
    )

    report_p.add_argument("--baseline", help="Snapshot or approved:NAME for the changes section")

    # --- demo ---
    demo_p = subparsers.add_parser(
        "demo", help="Generate demonstration HTML or PDF reports (no network scan)"
    )
    demo_p.add_argument("--format", choices=["html", "pdf"], default="html",
                          help="Engineering and executive reports. PDF requires the pdf extra and Chromium.")
    demo_p.add_argument(
        "--out", type=str, default=None,
        help="Engineering report path. PDF uses .pdf (default: output/demonstration_ot_recon_report.html)"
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


_unique_path = engine.unique_path
_resolve_output_base = engine.resolve_output_base


def _open_audit(config, prefix="scan"):
    """Start the per-scan audit log. Returns its path, or None if disabled."""

    try:
        return engine.open_audit(config, prefix=prefix, audit_dir=AUDIT_DIR)
    except engine.EngineError as e:
        print(f"[-] {e}")
        raise SystemExit(2)


def _render_scan_console(data, scan_ctx):
    generate_report(data)
    print_coverage_summary(data, scan_ctx)
    print_segmentation_summary(data, scan_ctx)
    print_alignment(data, scan_ctx)


def _machine_output(command, args):
    return (command in ("assets", "review", "evidence", "storage", "monitor")
            or (command == "drift" and args.format in ("json", "csv"))
            or (command == "history" and (getattr(args, "communications", None) is not None
                                          or getattr(args, "playback", None) is not None)))


def _console_job(command, args, **options):
    """Translate engine outcomes to the existing CLI and desktop conventions."""
    job = jobs.Job(command) if command == "diff" else jobs.ConsoleJob(command)
    try:
        result = engine.run_indexed(getattr(engine, f"{command}_job"), args, job, **options)
    except engine.ExitCode as exc:
        raise SystemExit(exc.code) from exc
    except engine.EngineError as exc:
        machine = _machine_output(command, args)
        print(f"[-] {exc}", file=sys.stderr if machine else sys.stdout)
        if isinstance(exc, engine.SnapshotUnavailable):
            return None
        raise SystemExit(exc.code) from exc
    job.emit("result", **result.to_dict())
    if result.outcome["exit_code"]:
        raise SystemExit(result.outcome["exit_code"])
    return result


def run_scan(args):
    _console_job("scan", args, on_report=_render_scan_console)


def run_evidence(args):
    _console_job("evidence", args)


def run_assets(args):
    _console_job("assets", args)


def run_review(args):
    _console_job("review", args)


def run_drift(args):
    _console_job("drift", args)


def _export(data, scan_ctx, out_format, args, outfile=None, keep_snapshots=None):
    """Compatibility wrapper for callers of the original CLI export helper."""

    try:
        return engine.export_outputs(data, scan_ctx, out_format, args, outfile,
                                     keep_snapshots, output_dir=OUTPUT_DIR)
    except engine.EngineError as exc:
        print(f"[-] {exc}")
        raise SystemExit(exc.code) from exc
    except engine.ExitCode as exc:
        raise SystemExit(exc.code) from exc


def run_passive(args):
    _console_job("passive", args, on_report=_render_scan_console)


def run_demo(args):
    _console_job("demo", args)


def run_report(args):
    _console_job("report", args)


def run_diff(args):
    result = _console_job("diff", args)
    if result is not None:
        data = result.data
        generate_diff_report(data, data["baseline_timestamp"], data["latest_timestamp"])


def run_monitor(args):
    from ot_recon.core import monitor

    def emit(row):
        print(json.dumps(row), flush=True)

    try:
        if args.interface is None:
            emit({"interfaces": sorted(monitor.counters())})
            return
        session = monitor.Session(args.interface, args.interval, args.duration)
        emit(session.snapshot())
        try:
            session.run(emit)
        except KeyboardInterrupt:
            session.stop.set()
        summary = session.snapshot()
        summary.pop("samples")
        emit(summary)
        if summary["error"]:
            raise SystemExit(1)
    except monitor.MonitorError as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(1) from exc


def run_storage(args):
    _console_job("storage", args)


def run_history(args):
    result = _console_job("history", args)
    if result and _machine_output("history", args):
        print(json.dumps(result.data, indent=2))


def _poc_dir(config):
    raw = (config.get("poc") or {}).get("directory") or "pocs"
    path = Path(raw)
    return path if path.is_absolute() else PROJECT_ROOT / path


def _load_json_arg(value):
    """Accept either a path to a JSON file or an inline JSON value."""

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
        hosts = history.migrate_snapshot(loaded)["hosts"]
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
    """CLI wrapper for engine.tags_job: same console output and exit codes."""
    from ot_recon.core import tags

    result = _console_job("tags", args)
    if result.output_format in ("table", "all"):
        print(tags.format_result(result.data))


def run_poc_command(args):
    """Dispatch `ot-recon poc ...` (list / scaffold / assess / validate)."""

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
    if not _machine_output(args.command, args):
        banner()

    if args.command == "scan":
        run_scan(args)
    elif args.command == "passive":
        run_passive(args)
    elif args.command == "evidence":
        run_evidence(args)
    elif args.command == "assets":
        run_assets(args)
    elif args.command == "review":
        run_review(args)
    elif args.command == "drift":
        run_drift(args)
    elif args.command == "diff":
        run_diff(args)
    elif args.command == "monitor":
        run_monitor(args)
    elif args.command == "storage":
        run_storage(args)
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
