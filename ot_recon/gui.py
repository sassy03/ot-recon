# ot_recon/gui.py
#
# Optional GUI front-end for ot-recon, built with Gooey. Kept as a
# separate entry point from main.py so the plain CLI (`ot-recon ...`)
# never requires wxPython/Gooey as a dependency - only people who want
# the GUI (`ot-recon-gui`) need those installed.
#
# Reuses run_scan/run_diff/run_history from main.py directly, so there is
# exactly one implementation of the actual logic; this file only adds a
# GooeyParser-based argument form on top of it.

import argparse
import inspect
import sys

from gooey import Gooey, GooeyParser

from ot_recon.main import (
    run_scan, run_diff, run_history, run_report, run_demo,
    run_passive, run_drift, run_poc_command, run_tags, add_review_parser, run_review,
)


def _no_color_kwargs():
    """Python 3.14+ colorizes argparse help by default (ANSI escapes).
    Gooey copies that colored usage text into its sidebar labels, so they
    render as raw escape codes. Disable color when the interpreter supports
    the option; older versions of argparse have no color support anyway."""

    try:
        params = inspect.signature(argparse.ArgumentParser.__init__).parameters
    except (TypeError, ValueError):
        return {}

    return {"color": False} if "color" in params else {}


def make_gui_parser():
    """Build the GooeyParser form without launching any GUI. Separate from
    the @Gooey-decorated build_gui_parser() below so tests can construct
    it and check it stays in sync with main.build_parser()."""

    no_color = _no_color_kwargs()

    parser = GooeyParser(
        prog="ot-recon",
        description="OT Network Recon Tool (Safe & OT-aware)",
        **no_color,
    )

    subparsers = parser.add_subparsers(dest="command")

    # --- scan ---
    scan_p = subparsers.add_parser(
        "scan", help="Discover and fingerprint OT assets on a subnet", **no_color
    )
    scan_p.add_argument("target", help="Target subnet (e.g. 192.168.1.0/24)")
    scan_p.add_argument("--verbose", action="store_true", help="Show detailed scan output")
    scan_p.add_argument(
        "--udp", action="store_true",
        help="Also scan UDP OT ports (EtherNet/IP I/O, SNMP). Requires root/sudo."
    )
    scan_p.add_argument(
        "--workers", type=int, default=None,
        help="Concurrent fingerprinting workers (blank = set by the scan profile)"
    )
    scan_p.add_argument(
        "--format", choices=["table", "json", "csv", "html", "all"], default=None,
        help="Output format(s). 'table' prints to console; json/csv/html/all also write files. "
             "html = the full assessment report."
    )
    # FileSaver/FileChooser give native OS file dialogs instead of a plain
    # text box for anything path-shaped.
    scan_p.add_argument(
        "--report-name", type=str, default=None,
        help="Custom filename for exported report(s) without extension (saved under output/<name>.<ext>). "
             "Default: timestamped name (output/report_YYYYMMDD_HHMMSS.<ext>)."
    )
    scan_p.add_argument(
        "--outfile", widget="FileSaver",
        help="Base path/name for exported report file(s). Takes precedence over --report-name."
    )
    scan_p.add_argument(
        "--config", widget="FileChooser",
        help="Site-specific config YAML, layered on top of data/config.yaml."
    )
    scan_p.add_argument(
        "--no-history", action="store_true",
        help="Don't save this run as a history snapshot."
    )
    scan_p.add_argument(
        "--compare", type=str, default=None, metavar="SNAPSHOT",
        help="Compare with approved:NAME or a snapshot (path, history file name, "
             "or timestamp). Also feeds the HTML delta view."
    )
    scan_p.add_argument(
        "--fail-on-drift", type=str, default="none",
        choices=["none", "low", "medium", "high", "critical"],
        help="Exit 3 when drift against --compare reaches this severity."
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
        help="Supplement local CVE correlation with a live NVD lookup (needs internet "
             "and the cve-live extra). Set the NVD_API_KEY env var for higher rate limits."
    )
    scan_p.add_argument(
        "--cve-timeout", type=int, default=None,
        help="Per-request HTTP timeout in seconds for live NVD API lookups (default: from config, 30s)."
    )
    scan_p.add_argument(
        "--profile", choices=["safe", "standard", "fast"], default=None,
        help="How hard to lean on the network. safe = gentle (recommended for live OT "
             "networks), standard, fast = original aggressive timing. Blank = use config."
    )
    scan_p.add_argument(
        "--scope", type=str, default=None,
        help="Refuse to run unless the target is inside these comma-separated networks "
             "(typo guard), e.g. 192.168.10.0/24"
    )
    scan_p.add_argument(
        "--exclude", type=str, default=None,
        help="Comma-separated IPs/CIDRs never to scan (fragile devices)."
    )
    scan_p.add_argument(
        "--force", action="store_true",
        help="Override sanity refusals (non-private / oversized / hostname target). "
             "Cannot override the configured allowlist."
    )
    scan_p.add_argument(
        "--dry-run", action="store_true",
        help="Show exactly what would be run. Nothing is sent, nothing is written."
    )
    scan_p.add_argument(
        "--include-self", action="store_true",
        help="Include this machine's own IP address(es) in the scan. By default the "
             "scanning host is auto-detected and excluded."
    )
    scan_p.add_argument(
        "--deep", "--deep-inspection", action="store_true", default=None,
        dest="deep_inspection",
        help="Enable deep active OT protocol inspection (CIP Backplane Chassis enumeration, "
             "Siemens S7comm keyswitch & SZL security levels, Modbus TCP MEI device identification)."
    )

    # --- passive ---
    passive_p = subparsers.add_parser(
        "passive",
        help="Discover OT assets from a capture file (sends no packets)",
        **no_color,
    )
    passive_p.add_argument(
        "--pcap", widget="FileChooser", required=True,
        help="pcap or pcapng capture to analyse, e.g. one taken on a mirror/SPAN port."
    )
    passive_p.add_argument(
        "--config", widget="FileChooser", default=None,
        help="Path to a site config.yaml overriding the bundled defaults."
    )
    passive_p.add_argument(
        "--format", type=str, default=None,
        choices=["table", "json", "csv", "html", "all"],
        help="Export format. 'table' (default) prints to the console only."
    )
    passive_p.add_argument(
        "--outfile", widget="FileSaver", default=None,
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
        help="Supplement local CVE correlation with a live NVD lookup (needs internet "
             "and the cve-live extra). Set the NVD_API_KEY env var for higher rate limits."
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

    add_review_parser(subparsers, **no_color)

    # --- drift ---
    drift_p = subparsers.add_parser(
        "drift",
        help="Prioritised changes between two snapshots (new devices, firmware changes, new findings)",
        **no_color,
    )
    drift_p.add_argument(
        "--baseline", widget="FileChooser", default=None,
        help="Older snapshot or approved:NAME (path, file name, or timestamp; "
             "default: second-most-recent)"
    )
    drift_p.add_argument(
        "--latest", widget="FileChooser", default=None,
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
    diff_p = subparsers.add_parser(
        "diff", help="Compare two saved scan snapshots", **no_color
    )
    diff_p.add_argument(
        "--from", dest="from_snapshot", widget="FileChooser",
        help="Older snapshot or approved:NAME (default: second-most-recent in output/history/)"
    )
    diff_p.add_argument(
        "--to", dest="to_snapshot", widget="FileChooser",
        help="Newer snapshot (default: most recent in output/history/)"
    )

    # --- history ---
    history_p = subparsers.add_parser(
        "history", help="List saved scan snapshots", **no_color
    )
    history_p.add_argument(
        "--limit", type=int, default=20,
        help="Max number of snapshots to list, most recent first"
    )

    # --- report ---
    report_p = subparsers.add_parser(
        "report", help="Render an HTML report from a saved scan", **no_color
    )
    report_p.add_argument(
        "--snapshot", widget="FileChooser", default=None,
        help="Snapshot to render (blank = most recent)"
    )
    report_p.add_argument(
        "--out", widget="FileSaver", default=None,
        help="Where to save the HTML file (blank = output/report.html)"
    )
    report_p.add_argument(
        "--no-diff", action="store_true",
        help="Leave out the 'changes since the previous scan' section."
    )

    report_p.add_argument("--baseline", help="Snapshot or approved:NAME for comparison")

    # --- demo ---
    demo_p = subparsers.add_parser(
        "demo", help="Generate a demonstration HTML report (no network scan)", **no_color
    )
    demo_p.add_argument(
        "--out", widget="FileSaver", default=None,
        help="Where to save the HTML file (blank = output/demonstration_ot_recon_report.html)"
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
        **no_color,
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
    tags_p.add_argument("--out", widget="FileSaver", default=None,
                        help="Base output path for JSON/CSV (default: output/tags_<ip>_<timestamp>)")
    tags_p.add_argument("--config", widget="FileChooser", default=None, help="Site config YAML")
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
        **no_color,
    )
    poc_sub = poc_p.add_subparsers(dest="poc_command")

    poc_list = poc_sub.add_parser(
        "list", help="List modules and validate their metadata", **no_color
    )
    poc_list.add_argument(
        "--dir", widget="FileChooser", default=None,
        help="Module directory (default: from config)"
    )
    poc_list.add_argument(
        "--config", widget="FileChooser", default=None, help="Site config YAML"
    )

    poc_scaffold = poc_sub.add_parser(
        "scaffold", help="Generate a module skeleton for a CVE", **no_color
    )
    poc_scaffold.add_argument(
        "--cve", required=True, help="CVE/advisory ID, e.g. CVE-2025-11044"
    )
    poc_scaffold.add_argument(
        "--out", widget="FileSaver", default=None,
        help="Output directory (default: from config)"
    )
    poc_scaffold.add_argument(
        "--vendor", default=None, help="Vendor for the module metadata"
    )
    poc_scaffold.add_argument(
        "--title", default=None, help="Human-readable module name"
    )
    poc_scaffold.add_argument(
        "--config", widget="FileChooser", default=None, help="Site config YAML"
    )

    poc_assess = poc_sub.add_parser(
        "assess", help="Statically assess a CVE against a host JSON (no traffic)",
        **no_color,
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
    poc_assess.add_argument(
        "--config", widget="FileChooser", default=None, help="Site config YAML"
    )

    poc_validate = poc_sub.add_parser(
        "validate", help="Run a module against one authorised private lab host",
        **no_color,
    )
    poc_validate.add_argument(
        "--module", widget="FileChooser", required=True, help="Path to the module .py"
    )
    poc_validate.add_argument(
        "--target", required=True, help="Single private lab IPv4 address"
    )
    poc_validate.add_argument(
        "--cve", default=None, help="Expected CVE (must match META)"
    )
    poc_validate.add_argument(
        "--context", widget="FileChooser", default=None,
        help="Host JSON file passed to check()"
    )
    poc_validate.add_argument(
        "--timeout", type=int, default=None, help="Override the module timeout"
    )
    poc_validate.add_argument(
        "--config", widget="FileChooser", default=None, help="Site config YAML"
    )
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


@Gooey(
    program_name="OT-Recon",
    program_description="OT Network Reconnaissance Tool",
    default_size=(900, 700),
    tabbed_groups=True,
    target=f'"{sys.executable}" -u -m ot_recon.gui',
    # ot-recon's fingerprinter already prints "Fingerprinted N/M (ip)" as
    # each host finishes - Gooey can turn that straight into a real
    # progress bar with no changes to the scanning code itself.
    progress_regex=r"Fingerprinted (\d+)/(\d+)",
    progress_expr="x[0] / x[1] * 100",
    hide_progress_msg=False,
    # NOTE: do NOT set richtext_controls=True. It selects Gooey's
    # RichTextConsole, which calls colored.style.ESC - removed in recent
    # releases of the `colored` package - so the whole GUI crashed at
    # startup (AttributeError). The plain console is all this tool needs.
)
def build_gui_parser():
    return make_gui_parser().parse_args()


def gui_main():
    args = build_gui_parser()

    # run_scan/run_diff/run_history read args.config / args.outfile as
    # plain strings via Path(...); GooeyParser's FileChooser/FileSaver
    # widgets already hand back plain path strings (or None if left
    # blank), so these drop straight in with zero changes to main.py.
    if args.command == "scan":
        run_scan(args)
    elif args.command == "diff":
        run_diff(args)
    elif args.command == "history":
        run_history(args)
    elif args.command == "report":
        run_report(args)
    elif args.command == "demo":
        run_demo(args)
    elif args.command == "passive":
        run_passive(args)
    elif args.command == "review":
        run_review(args)
    elif args.command == "drift":
        run_drift(args)
    elif args.command == "tags":
        run_tags(args)
    elif args.command == "poc":
        run_poc_command(args)


if __name__ == "__main__":
    gui_main()
