# ot_recon/core/engine.py
#
# Command logic without console presentation.
#
# Each *_job function takes the same argparse namespace as the CLI plus a
# Job (ot_recon/core/jobs.py). It returns a JobResult and reports progress,
# log lines and written files through the job. A refused or failed run
# raises EngineError(message, code); the CLI wrapper prints the message and
# exits with that code.
#
# main.py keeps thin run_* wrappers that print the final result. Keeping
# presentation in main.py is what lets a web front-end reuse the same
# functions and render the JobResult itself.

import json
import sys
from datetime import datetime
from pathlib import Path

from ot_recon import __version__
from ot_recon.core import (
    alerting, applicability, coverage, drift, guardrails, history, plan,
    profiles, runner, tags, zones,
)
from ot_recon.core.classifier import classify
from ot_recon.core.config import load_config
from ot_recon.core.enricher import enrich
from ot_recon.core.exporter import export_csv, export_json
from ot_recon.core.fingerprinter import fingerprint
from ot_recon.core.jobs import JobResult
from ot_recon.core.netutils import get_local_ips
from ot_recon.core.parser import parse_results
from ot_recon.core.paths import AUDIT_DIR, OUTPUT_DIR
from ot_recon.core.report_html import export_html
from ot_recon.core.risk import assess_risk
from ot_recon.core.scanner import (
    clear_artifacts, discover_hosts, get_nmap_version, scan_live_hosts,
)


class EngineError(Exception):
    """A run that cannot start or cannot finish. CLI prints it as '[-] ...'."""

    def __init__(self, message, code=2):
        super().__init__(message)
        self.code = code


class ExitCode(Exception):
    """Stop with an exit code without printing an error message."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _log(job, text, level="info"):
    """Send a line to the job. Without a job (legacy callers) print it."""

    if job is not None:
        job.log(text, level=level)
    else:
        print(text, file=sys.stderr if level == "stderr" else sys.stdout)


def open_audit(config, prefix="scan", audit_dir=None):
    """Start the per-run audit log. Returns its path, or None if disabled.

    If auditing is enabled but the log can't be created, the run is
    REFUSED rather than run unaudited - for a safety feature, failing
    open would be worse than stopping. main.py passes its own AUDIT_DIR so
    patching main.AUDIT_DIR keeps working.
    """

    if not config.get("audit", {}).get("enabled", True):
        return None

    ts = datetime.now().astimezone().strftime("%Y%m%d_%H%M%S")
    path = Path(audit_dir or AUDIT_DIR) / f"{prefix}_{ts}.jsonl"

    try:
        runner.configure(path)
    except OSError as e:
        raise EngineError(
            f"Cannot write the audit log ({path}): {e}\n"
            "    Refusing to scan unaudited. Fix the path, or set audit.enabled: false in config."
        )

    return path


def tags_job(args, job):
    """Read controller tags/blocks with read-only requests."""

    import ipaddress

    job.check_cancelled()
    config = load_config(getattr(args, "config", None))

    try:
        addr = ipaddress.IPv4Address(str(args.target).strip())
    except ValueError:
        raise EngineError("tags needs one IPv4 address (no subnet or hostname).")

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
            raise EngineError(f"{addr} is in the configured exclude list.")
    except guardrails.ScopeError as e:
        raise EngineError(str(e))

    db_reads = []
    for spec in getattr(args, "db", None) or []:
        try:
            db_reads.append(tags.parse_db_spec(spec))
        except ValueError as e:
            raise EngineError(str(e))

    open_audit(config, prefix="tags")
    runner.log_event("tags_start", target=str(addr), vendor=args.vendor,
                     values=bool(args.values), db=list(getattr(args, "db", None) or []))
    try:
        vendor = args.vendor
        if vendor == "auto":
            job.progress("detect", 0, 1, f"Detecting vendor on {addr}")
            vendor, _ = tags.detect_vendor(str(addr), timeout=args.timeout)
            job.progress("detect", 1, 1, "Vendor detected" if vendor else "No vendor detected")
            job.check_cancelled()
            if not vendor:
                raise EngineError(
                    f"No readable Siemens S7 or Rockwell EtherNet/IP identity from {addr}.",
                    code=1,
                )

        job.check_cancelled()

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
        raise EngineError(str(e))
    finally:
        runner.reset()

    out_fmt = args.format
    if args.out and out_fmt == "table":
        out_fmt = "json"

    if out_fmt == "table":
        return JobResult(command="tags", data=result, output_format="table")

    ts = datetime.now().astimezone().strftime("%Y%m%d_%H%M%S")
    base = Path(args.out) if args.out else OUTPUT_DIR / f"tags_{str(addr).replace('.', '_')}_{ts}"
    base.parent.mkdir(parents=True, exist_ok=True)
    artifacts = []
    if out_fmt in ("json", "all"):
        path = base.with_suffix(".json")
        path.write_text(json.dumps(result, indent=2, ensure_ascii=False, default=str),
                        encoding="utf-8")
        artifacts.append({"kind": "json", "path": str(path)})
    if out_fmt in ("csv", "all"):
        path = base.with_suffix(".csv")
        path.write_text(tags.result_to_csv(result), encoding="utf-8")
        artifacts.append({"kind": "csv", "path": str(path)})
    for art in artifacts:
        job.artifact(art["kind"], art["path"])
        job.log(f"[+] Wrote {art['path']}")

    return JobResult(command="tags", data=result, artifacts=artifacts, output_format=out_fmt)


def resolve_output_base(base, extensions):
    """If any file with `base.<ext>` already exists, find base_1, base_2, etc.
    so all output formats for this scan share the exact same stem without overwriting."""

    base = Path(base)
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


def _refuse(config, args, reason):
    """Record a refused scan in the audit log and stop with EngineError."""

    if not args.dry_run:
        open_audit(config)
        runner.log_event("refused", target=args.target, reason=reason,
                         user=runner.current_user(), argv=sys.argv[1:])
        runner.reset()

    raise EngineError(f"Scan refused: {reason}")


def reachability_flows(data, policy, local_ips=None):
    """Cross-zone paths an active scan actually proved.

    The scan is itself traffic: this workstation reached every port it reports
    open. When the scanner sits in a declared zone, each open port on a host in
    a different zone is a real boundary crossing that the conduit model either
    permits or does not. When the scanner is outside every zone nothing was
    observed worth judging, so no flows are invented.
    """

    ips = get_local_ips() if local_ips is None else local_ips
    sources = [
        ip for ip in ips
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


def _diff_against(path, data):
    """(diff, baseline timestamp) against one saved snapshot."""

    snapshot = history.load_snapshot(path)

    return history.diff_snapshots(snapshot.get("hosts", []), data), snapshot.get("timestamp")


def deliver_drift_alert(result, args, baseline_ts=None, host_count=None, job=None):
    """Post the drift verdict to --webhook, if one was given. Never changes exit codes."""

    url = getattr(args, "webhook", None)
    if not url:
        return

    sent, detail = alerting.deliver_drift(
        url, result, baseline_ts=baseline_ts, host_count=host_count,
        timeout=getattr(args, "webhook_timeout", 5),
    )

    # Keep stdout byte-clean for json/csv consumers; the confirmation is context.
    context_level = (
        "stderr" if getattr(args, "format", "text") in ("json", "csv") else "info"
    )

    if sent:
        _log(job, f"[+] Drift webhook delivered ({detail})", level=context_level)
    elif detail == "no drift events":
        _log(job, "[i] No drift events this run: webhook not sent.", level=context_level)
    else:
        _log(job, f"[-] Drift webhook failed: {detail}", level="stderr")


def _report_drift(baseline_path, data, args, job=None):
    """Report changes against an explicit baseline, and honour --fail-on-drift."""

    try:
        diff, baseline_ts = _diff_against(baseline_path, data)
    except (OSError, ValueError) as e:
        _log(job, f"[-] Could not compare against {baseline_path}: {e}")
        return

    result = drift.analyse(diff, data)

    _log(job, f"[+] Drift since {baseline_ts or baseline_path.name}:")

    for line in drift.format_lines(result):
        _log(job, line)

    deliver_drift_alert(result, args, baseline_ts=baseline_ts, host_count=len(data), job=job)

    if drift.at_least(result, getattr(args, "fail_on_drift", "none")):
        raise ExitCode(3)


def export_outputs(data, scan_ctx, out_format, args, outfile=None, keep_snapshots=None,
                   output_dir=None, job=None):
    """Write JSON/CSV/HTML and the history snapshot, for any pipeline source."""

    base_dir = Path(output_dir) if output_dir else OUTPUT_DIR
    report_ts = datetime.now().astimezone().strftime("%Y%m%d_%H%M%S")
    report_name = getattr(args, "report_name", None)

    if report_name:
        r_path = Path(report_name)
        base = r_path if r_path.parent != Path(".") else base_dir / r_path.name
    elif outfile:
        base = Path(outfile)
    else:
        base = base_dir / f"report_{report_ts}"

    active_exts = []
    if out_format in ("json", "all"):
        active_exts.append(".json")
    if out_format in ("csv", "all"):
        active_exts.append(".csv")
    if out_format in ("html", "all"):
        active_exts.append(".html")

    if active_exts:
        base = resolve_output_base(base, tuple(active_exts))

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
            _log(job, f"[-] {e}")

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
        _report_drift(baseline_path, data, args, job=job)


def scan_job(args, job, on_report=None):
    """Run an active scan: guardrails, discovery, fingerprint, risk, export.

    Headless: writes nothing to stdout/stderr itself. Log lines go through
    job.log. When given, on_report(data, scan_ctx) is called at the point
    where a console table would be shown (the CLI wrapper passes it).
    """

    job.check_cancelled()
    config = load_config(args.config)

    # --- scan profile (CLI > explicit config value > profile) ---
    try:
        settings = profiles.resolve(config, cli_profile=args.profile, cli_workers=args.workers)
    except ValueError as e:
        raise EngineError(str(e))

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
        local_ips = get_local_ips() if exclude_self else set()
        steps = plan.build_plan(
            args.target, settings, config, exclude, args.udp, local_ips,
            cve_config.get("live_lookup"),
            config["scan"]["tcp_ports"], config["scan"]["udp_ports"],
            deep_inspection=deep_mode,
        )
        text = plan.format_plan(steps, settings, scope_info, exclude, local_ips)
        job.log(text)
        return JobResult(command="scan", data={"plan": text}, output_format="dry-run")

    audit_path = open_audit(config)

    try:
        started = datetime.now().astimezone().isoformat(timespec="seconds")
        runner.log_event(
            "scan_start", tool_version=__version__, user=runner.current_user(),
            target=args.target, profile=settings["name"], settings=settings,
            scope=scope_info, excluded=exclude, argv=sys.argv[1:],
            udp=bool(args.udp), cve_live=bool(cve_config.get("live_lookup")),
            deep_inspection=deep_mode,
        )

        for note in scope_info["overridden"]:
            job.log(f"[!] Guardrail overridden with --force: {note}")
        job.log(f"[+] Scan profile: {settings['name']} - {settings.get('description', '')}")
        if deep_mode:
            job.log("[+] Deep OT Protocol Inspection enabled (CIP Backplane, S7comm SZL, Modbus MEI)")

        # Start from a clean slate so this run can only ever see its own output.
        clear_artifacts()
        nmap_version = get_nmap_version()

        job.progress("discover", 0, 1, f"Discovering live hosts in {args.target}")
        hosts = discover_hosts(
            args.target, args.verbose, exclude_self=exclude_self,
            pacing=tcp_pacing, exclude=exclude,
        )
        job.progress("discover", 1, 1, f"{len(hosts)} live host(s) found")
        job.check_cancelled()

        job.progress("scan", 0, 1, "Scanning OT ports")
        scan_live_hosts(
            hosts, args.verbose, udp=args.udp,
            tcp_ports=config["scan"]["tcp_ports"],
            udp_ports=config["scan"]["udp_ports"],
            pacing=tcp_pacing, udp_pacing=udp_pacing,
        )
        job.progress("scan", 1, 1, "Port scan complete")
        job.check_cancelled()

        data = parse_results()
        # Only hosts discovered THIS run may enter the pipeline - the
        # fingerprinter actively probes everything it is handed.
        discovered = set(hosts)
        data = [h for h in data if h["ip"] in discovered]

        data = enrich(data)
        job.progress("fingerprint", 0, 1, f"Fingerprinting {len(data)} asset(s)")
        data = fingerprint(
            data, args.verbose, workers=settings["workers"],
            script_timeout=settings["nmap_script_timeout"],
            pacing=tcp_pacing, version_intensity=settings.get("version_intensity"),
            deep_inspection=deep_mode,
        )
        job.progress("fingerprint", 1, 1, "Fingerprinting complete")
        job.check_cancelled()

        job.progress("assess", 0, 1, "Classifying assets and assessing risk")
        data = classify(data)
        data = assess_risk(data, cve_config=cve_config, verbose=args.verbose)
        # Static, traffic-free applicability verdicts for every curated CVE
        # rule that mentions this host's vendor. Attached to the host so it
        # lands in JSON/HTML/history without changing the risk engine.
        data = applicability.annotate(data)
        job.progress("assess", 1, 1, "Risk assessment complete")
        job.check_cancelled()

        scan_ctx = {
            "tool_version": __version__,
            "nmap_version": nmap_version,
            "operator": runner.current_user(),
            "target": args.target,
            "started": started,
            "finished": datetime.now().astimezone().isoformat(timespec="seconds"),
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
            zones.annotate(data, scan_ctx, policy, flows=reachability_flows(data, policy))

        job.check_cancelled()

        # Console rendering belongs to the caller. The CLI shows the table
        # and coverage summary here; the web UI renders from the result.
        if on_report is not None:
            on_report(data, scan_ctx)

        job.progress("export", 0, 1, "Writing reports")
        export_outputs(data, scan_ctx, out_format, args, outfile,
                       keep_snapshots=config["output"].get("keep_snapshots"), job=job)
        job.progress("export", 1, 1, "Reports written")

        runner.log_event(
            "scan_end", hosts_discovered=len(hosts), hosts_reported=len(data),
            commands_run=runner.command_count(),
        )
        if audit_path:
            job.log(f"[+] Audit log: {audit_path}")
    finally:
        runner.reset()

    return JobResult(
        command="scan",
        data={"hosts": data, "scan": scan_ctx},
        artifacts=[],
        output_format=out_format,
    )
