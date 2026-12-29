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
from http.client import HTTPException
import sqlite3
from contextlib import contextmanager, ExitStack
from functools import wraps
import zipfile
import sys
from datetime import datetime
from pathlib import Path
from uuid import uuid4

from ot_recon import __version__
from ot_recon.core import (
    alerting, assets, assurance, communications, components, coverage, demo, drift, evidence, fleet, guardrails, history,
    iec62443, pcap, passive, plan, profiles, remediation, report_context, reviews, runner, snmp_inventory, storage, tags, zones,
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
from ot_recon.core.report_html import available_report_path, executive_path, export_html, render_asset_timeline
from ot_recon.core.risk import assess_risk
from ot_recon.core.scanner import (
    clear_artifacts, discover_hosts, get_nmap_version, scan_live_hosts,
)


class EngineError(Exception):
    """A run that cannot start or cannot finish. CLI prints it as '[-] ...'."""

    def __init__(self, message, code=2):
        super().__init__(message)
        self.code = code


class SnapshotUnavailable(EngineError):
    """Legacy diff/report CLI prints these diagnostics without a nonzero exit."""


class ExitCode(Exception):
    """Stop with an exit code without printing an error message."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


@contextmanager
def _execution(args, job):
    from .job_history import JobHistory
    from .jobs import HistoryUnavailable

    if storage.workspace() is not None and not storage.owns_session(job):
        raise EngineError("Another job is already running in this execution context.")
    if storage.workspace() is not None or getattr(args, "dry_run", False):
        yield
        return
    with ExitStack() as stack:
        try:
            # Persistent Web jobs hold this same lease from submission through terminal state.
            if job._lease is None:
                lease = JobHistory(OUTPUT_DIR).lease()
                if lease is None:
                    raise EngineError("Another job is already running in this output directory.")
                stack.callback(lease.close)
            stack.enter_context(storage.session(OUTPUT_DIR, job))
        except (HistoryUnavailable, OSError) as exc:
            raise EngineError(f"Cannot prepare assessment storage: {exc}") from exc
        try:
            yield
        except OSError as exc:
            raise EngineError(f"Assessment I/O failed: {exc}") from exc


def _isolated(work):
    """Also isolate callers that invoke the engine directly."""
    @wraps(work)
    def invoke(args, job, *positional, **options):
        with _execution(args, job):
            return work(args, job, *positional, **options)
    return invoke


def run_indexed(work, args, job, **options):
    """Hold output ownership through publication and indexing, including partial failures."""
    with ExitStack() as stack:
        if job is not None and (
            job.command in ("scan", "passive", "tags", "report", "demo", "storage")
            or getattr(args, "out", None) or getattr(args, "dossier_format", "auto") != "auto"
        ):
            stack.enter_context(_execution(args, job))
        try:
            result = work(args, job, **options)
        except BaseException:
            if job is not None and job.artifacts:
                _index(JobResult(job.command, artifacts=job.artifacts), args, job)
            raise
        _index(result, args, job)
        return result


def _index(result, args, job):
    if getattr(result, "artifacts", None):
        from . import artifacts
        import sqlite3
        try:
            artifacts.record(OUTPUT_DIR, result, args)
        except (OSError, sqlite3.Error, ValueError, TypeError, AttributeError) as exc:
            _log(job, f"Artifact indexing unavailable: {exc}", level="stderr")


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
    path = Path(audit_dir or AUDIT_DIR) / f"{prefix}_{ts}_{uuid4().hex}.jsonl"

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("x", encoding="utf-8"):
            pass
        runner.configure(path)
    except OSError as e:
        raise EngineError(
            f"Cannot write the audit log ({path}): {e}\n"
            "    Refusing to scan unaudited. Fix the path, or set audit.enabled: false in config."
        )

    return path


def _job_config(args, job):
    managed = getattr(args, "_site_config", None)
    if managed is None:
        return load_config(getattr(args, "config", None))
    site = args._site_revision
    job.log(f"[+] Managed site {site['name']} / revision {site['revision']}")
    return managed


def _record_site_revision(args, metadata):
    """Keep web revision metadata separate from the CLI/desktop argument contract."""
    revision = getattr(args, "_site_revision", None)
    if revision:
        metadata["site_configuration"] = dict(revision)


@_isolated
def tags_job(args, job):
    """Read controller tags/blocks with read-only requests."""

    import ipaddress

    job.check_cancelled()
    config = _job_config(args, job)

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

    _record_site_revision(args, result)
    out_fmt = args.format
    if args.out and out_fmt == "table":
        out_fmt = "json"

    if out_fmt == "table":
        return JobResult(command="tags", data=result, output_format="table")

    ts = datetime.now().astimezone().strftime("%Y%m%d_%H%M%S")
    base = Path(args.out) if args.out else OUTPUT_DIR / f"tags_{str(addr).replace('.', '_')}_{ts}"
    if not args.out:
        base = resolve_output_base(base, (".json", ".csv"))
    base.parent.mkdir(parents=True, exist_ok=True)
    artifacts = []
    if out_fmt in ("json", "all"):
        path = base.with_suffix(".json")
        with storage.output(path, replace=bool(args.out)) as stream:
            json.dump(result, stream, indent=2, ensure_ascii=False, default=str, allow_nan=False)
        job.artifact("json", str(path))
        artifacts.append({"kind": "json", "path": str(path)})
    if out_fmt in ("csv", "all"):
        path = base.with_suffix(".csv")
        with storage.output(path, replace=bool(args.out)) as stream:
            stream.write(tags.result_to_csv(result))
        job.artifact("csv", str(path))
        artifacts.append({"kind": "csv", "path": str(path)})
    for art in artifacts:
        job.log(f"[+] Wrote {art['path']}")

    return JobResult(command="tags", data=result, artifacts=artifacts, output_format=out_fmt)


def unique_path(path: Path) -> Path:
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


def resolve_output_base(base, extensions):
    """If any file with `base.<ext>` already exists, find base_1, base_2, etc.
    so all output formats for this scan share the exact same stem without overwriting."""

    base = Path(base)
    parent = base.parent
    stem = base.stem if base.suffix in extensions else (base.name if not base.suffix else base.stem)
    base_candidate = parent / stem

    if not any(Path(str(base_candidate) + ext).exists() for ext in extensions):
        return base_candidate

    counter = 1
    while True:
        candidate = parent / f"{stem}_{counter}"
        if not any(Path(str(candidate) + ext).exists() for ext in extensions):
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


def evidence_job(args, job):
    job.check_cancelled()
    artifacts = []
    try:
        if args.action == "pack":
            if not args.snapshot or not args.out or args.bundle or args.sha256:
                raise ValueError("Use pack --snapshot SOURCE --out NEW.zip [--capture FILE].")
            result = evidence.package(args.snapshot, args.out, args.capture, job.check_cancelled)
            artifacts.append({"kind": "evidence", "path": args.out})
            job.artifact("evidence", args.out)
        else:
            if not args.bundle or args.snapshot or args.out or args.capture:
                raise ValueError("Use verify --bundle FILE.zip [--sha256 DIGEST].")
            result = evidence.verify(args.bundle, args.sha256, job.check_cancelled)
    except (OSError, ValueError, zipfile.BadZipFile, NotImplementedError) as exc:
        raise EngineError(str(exc)) from exc
    job.log(json.dumps(result, indent=2))
    return JobResult(command="evidence", data=result, artifacts=artifacts, output_format="json")


def assets_job(args, job):
    job.check_cancelled()
    artifacts = []
    if args.out and args.action not in ("timeline", "export", "dossier"):
        raise EngineError("Use --out with assets timeline, dossier or export.")
    try:
        if args.action == "export":
            from ot_recon import sdk
            if not args.out:
                raise ValueError("Supply a new --out file.")
            result = sdk.export(args.site, args.out, args.format, args.mapping)
            artifacts.append({"kind": args.format, "path": args.out})
            job.artifact(args.format, args.out)
        elif args.action in ("dossier", "profile"):
            from ot_recon.core import dossier, report_html, report_pdf
            result = (dossier.update_profile(args) if args.action == "profile"
                      else dossier.read(args.site, args.id))
            fmt = getattr(args, "dossier_format", "auto")
            if args.action == "dossier" and (args.out or fmt != "auto"):
                out = Path(args.out) if args.out else unique_path(
                    OUTPUT_DIR / f'{result["site"]}_{result["id"]}_dossier.{fmt}')
                kind = out.suffix.lower().lstrip(".")
                if kind not in ("html", "pdf") or fmt not in ("auto", kind):
                    raise ValueError("Choose an .html or .pdf dossier destination.")
                job.check_cancelled()
                content = report_html.render_dossier(result)
                out.parent.mkdir(parents=True, exist_ok=True)
                if kind == "pdf":
                    try:
                        report_pdf.export_dossier(content, out)
                    except report_pdf.PDFError as exc:
                        raise EngineError(str(exc)) from exc
                else:
                    with storage.output(out) as stream:
                        stream.write(content)
                job.artifact(kind, str(out))
                artifacts.append(dict(kind=kind, path=str(out)))
        elif args.action in fleet.ACTIONS:
            result = fleet.execute(args, job.check_cancelled)
        elif args.action == "reconcile":
            if not args.snapshot:
                raise ValueError("Supply an explicit --snapshot to reconcile.")
            result = assets.ingest(args.site, args.snapshot, keep=args.keep, check=job.check_cancelled)
        elif args.action in ("risks", "criticality", "disposition"):
            result = remediation.execute(args)
        elif args.action in ("confirm", "separate", "unlink", "retire"):
            result = assets.decide(args.site, args.action, args.id, args.observation, args.note)
        else:
            result = assets.inspect(args.site, args.action, args.id)
            if args.out:
                job.check_cancelled()
                page = render_asset_timeline(result)
                out = Path(args.out)
                out.parent.mkdir(parents=True, exist_ok=True)
                with storage.output(out) as stream:
                    stream.write(page)
                job.artifact("html", str(out))
                artifacts.append({"kind": "html", "path": str(out)})
    except (OSError, ValueError, sqlite3.Error, zipfile.BadZipFile, NotImplementedError) as exc:
        raise EngineError(str(exc)) from exc
    job.log(json.dumps(result, indent=2))
    return JobResult(command="assets", data=result, artifacts=artifacts, output_format="json")


def review_job(args, job):
    job.check_cancelled()
    try:
        result = reviews.execute(args)
    except (OSError, ValueError) as exc:
        raise EngineError(str(exc)) from exc
    job.log(json.dumps(result, indent=2))
    return JobResult(command="review", data=result, output_format="json")


def compare_reference(reference, latest):
    if reviews.approved(reference):
        try:
            return reviews.compare(reference, latest)
        except (OSError, ValueError) as exc:
            raise EngineError(str(exc)) from exc
    path = reference if isinstance(reference, Path) else history.find_snapshot(reference)
    baseline = history.load_current_snapshot(path)
    return history.compare_snapshots(baseline, latest), baseline.get("timestamp", path.name)


def deliver_drift_alert(result, args, baseline_ts=None, host_count=None, job=None):
    """Post the drift verdict to --webhook, if one was given. Never changes exit codes."""

    url = getattr(args, "webhook", None)
    if not url:
        return

    approved = getattr(args, "_notification_url", None)
    try:
        sent, detail = alerting.deliver_drift(
            approved or url, result, baseline_ts=baseline_ts, host_count=host_count,
            timeout=getattr(args, "webhook_timeout", 5), approved=bool(approved),
        )
    except (OSError, ValueError, OverflowError, HTTPException):
        sent, detail = False, "delivery unavailable"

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
    return "sent" if sent else "skipped" if detail == "no drift events" else "failed"


def _drift_outcome(result, threshold, notification=None):
    """An assessment verdict is independent of successful job execution."""
    met = drift.at_least(result, threshold)
    return {
        "state": "threshold_met" if met else "changes" if result["events"] else "no_changes",
        "exit_code": 3 if met else 0,
        **({"notification": notification} if notification else {}),
        "threshold": threshold, "worst": result["worst"], "events": len(result["events"]),
        "limitations": list(result.get("limitations", [])),
    }


def _report_drift(baseline_path, baseline_ts, diff, data, args, job=None):
    """Use the same comparison as HTML, even if retention pruned the baseline."""
    result = diff.get("reviewed_drift") or drift.analyse(diff, data)

    _log(job, f"[+] Drift since {baseline_ts or baseline_path}:")

    for line in drift.format_lines(result):
        _log(job, line)

    notification = deliver_drift_alert(result, args, baseline_ts=baseline_ts, host_count=len(data), job=job)

    return _drift_outcome(result, getattr(args, "fail_on_drift", "none"), notification)


def export_outputs(data, scan_ctx, out_format, args, outfile=None, keep_snapshots=None,
                   output_dir=None, job=None):
    """Compatibility API for callers expecting artifacts or ExitCode(3)."""
    artifacts, outcome = _export_inventory(data, scan_ctx, out_format, args, outfile,
                                           keep_snapshots, output_dir, job)
    if outcome["exit_code"]:
        raise ExitCode(outcome["exit_code"])
    return artifacts


def _export_reports(hosts, path, fmt, **options):
    if fmt == "pdf":
        from ot_recon.core.report_pdf import PDFError, export_pdf
        try:
            export_pdf(hosts, path, **options)
        except (PDFError, OSError) as exc:
            raise EngineError(str(exc)) from exc
    else:
        export_html(hosts, path, executive=True, **options)
    return [{"kind": fmt, "path": str(path)},
            {"kind": "executive_" + fmt, "path": str(executive_path(path, "." + fmt))}]


def _report_destination(args, default):
    fmt = getattr(args, "format", None) or "html"
    base = Path(args.out) if getattr(args, "out", None) else OUTPUT_DIR / default
    if fmt == "pdf":
        base = base.with_suffix(".pdf")
    elif base.suffix.lower() == ".pdf":
        raise EngineError("Select --format pdf to write a .pdf file.")
    path = available_report_path(base, "." + fmt)
    path.parent.mkdir(parents=True, exist_ok=True)
    return fmt, path


def _export_inventory(data, scan_ctx, out_format, args, outfile=None, keep_snapshots=None,
                      output_dir=None, job=None):
    """Write all artifacts before evaluating the explicit comparison threshold."""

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
    report_format = "html" if out_format == "all" else out_format
    if report_format in ("html", "pdf"):
        active_exts.extend(("." + report_format, ".executive." + report_format))

    if active_exts:
        base = resolve_output_base(base, tuple(active_exts))

    artifacts = []

    def _written(kind, path):
        artifacts.append({"kind": kind, "path": str(path)})
        if job is not None:
            job.artifact(kind, str(path))

    compare = getattr(args, "compare", None)
    comparison = f"Explicit baseline {compare}" if compare else None
    diff = prev_ts = None
    try:
        if compare:
            if reviews.approved(compare):
                scan_ctx["review_run_id"] = uuid4().hex
            diff, prev_ts = compare_reference(compare, {"hosts": data, "scan": scan_ctx})
        elif report_format in ("html", "pdf"):
            diff, prev_ts, comparison = report_context.automatic({"hosts": data, "scan": scan_ctx})
    except (OSError, ValueError) as e:
        if compare and isinstance(e, history.SnapshotError):
            raise EngineError(f"Could not compare snapshots: {e}") from e
        comparison = "Explicit baseline unavailable. No comparison was performed."
        _log(job, f"[-] Could not compare snapshots: {e}")

    # Resolve the baseline before retention can prune it. Commit observations
    # before rendering so even a killed renderer leaves a re-renderable source.
    if not getattr(args, "no_history", False):
        snap_path = history.save_snapshot(data, meta=scan_ctx, keep=keep_snapshots)
        _written("snapshot", snap_path)

    base.parent.mkdir(parents=True, exist_ok=True)
    if out_format in ("json", "all"):
        path = Path(str(base) + ".json")
        report_ctx = scan_ctx
        if diff and diff.get("reviewed_drift"):
            report_ctx = dict(scan_ctx, change_review=diff["reviewed_drift"])
        export_json(data, path, scan=report_ctx)
        _written("json", path)

    if out_format in ("csv", "all"):
        path = Path(str(base) + ".csv")
        export_csv(data, path)
        _written("csv", path)

    if report_format in ("html", "pdf"):
        path = Path(str(base) + "." + report_format)
        review = report_context.review({"hosts": data, "scan": scan_ctx})
        reports = _export_reports(data, path, report_format, scan_ctx=scan_ctx,
                                  diff=diff, previous_timestamp=prev_ts, comparison=comparison,
                                  review=review)
        for artifact in reports:
            _written(artifact["kind"], artifact["path"])

    # Preserve the legacy ordering of returned paths. Job events follow disk order.
    if artifacts and artifacts[0]["kind"] == "snapshot":
        artifacts.append(artifacts.pop(0))

    outcome = {"state": "completed", "exit_code": 0}
    if compare and diff is not None:
        # Return the live review to the job without persisting decisions in raw history.
        if diff.get("reviewed_drift"):
            scan_ctx["change_review"] = diff["reviewed_drift"]
        outcome = _report_drift(compare, prev_ts, diff, data, args, job=job)
    elif compare or getattr(args, "fail_on_drift", "none") != "none":
        outcome.update(state="not_evaluated", threshold=getattr(args, "fail_on_drift", "none"),
                       limitations=["Comparison unavailable." if compare else "No explicit comparison baseline."])

    return artifacts, outcome


def _cve_config(config, args):
    settings = dict(config.get("cve", {}))
    if getattr(args, "cve_live", None) is not None:
        settings["live_lookup"] = args.cve_live
    if getattr(args, "cve_refresh", False):
        settings.update(live_lookup=True, refresh=True, _refreshed=set())
    if getattr(args, "cve_timeout", None) is not None:
        settings["request_timeout"] = args.cve_timeout
    return settings


def _assess_inventory(data, cve_config, args, job):
    job.check_cancelled()
    job.progress("assess", 0, 1, "Classifying assets and assessing risk")
    data = classify(data)
    if cve_config.get("live_lookup"):
        mode = "refresh" if cve_config.get("refresh") else "cache first"
        auth = "API key configured" if cve_config.get("api_key") else "anonymous"
        job.log(f"[+] NVD enabled ({mode}, {auth}). Vendor/model queries may leave this system.")
    data = assess_risk(data, cve_config=cve_config, verbose=getattr(args, "verbose", False))
    if cve_config.get("live_lookup"):
        job.log(coverage.nvd_summary(data))
    job.progress("assess", 1, 1, "Risk assessment complete")
    job.check_cancelled()
    return data


def _finish_inventory(data, scan_ctx, config, args, job, on_report, *, flows=None):
    """Apply coverage and zone policy, then render and export exactly once."""
    _record_site_revision(args, scan_ctx)
    data = [components.view(host) for host in data]
    coverage.annotate(data, scan_ctx)
    policy = zones.load_policy(config)
    if policy:
        # Empty passive flow sets must never be replaced by active reachability.
        if scan_ctx["mode"] == "active":
            flows = reachability_flows(data, policy)
        evaluation = zones.annotate(data, scan_ctx, policy, flows=flows)
    job.check_cancelled()
    scan_ctx["assessment"] = evidence.assessment(scan_ctx, config)
    for host in data:
        evidence.identify(host)
    if policy:
        for item in scan_ctx.get("segmentation_findings", []):
            evidence.identify({"ip": item["ip"], "risks": [item]})
        try:
            scan_ctx["assurance"] = assurance.record(config, scan_ctx, policy, evaluation)
        except ValueError as exc:
            raise EngineError(f"Invalid segmentation exception: {exc}") from exc
    if on_report is not None:
        on_report(data, scan_ctx)
    job.check_cancelled()
    output = config["output"]
    out_format = args.format or output["format"]
    job.progress("export", 0, 1, "Writing reports")
    artifacts, outcome = _export_inventory(
        data, scan_ctx, out_format, args, args.outfile or output["outfile"],
        keep_snapshots=output.get("keep_snapshots"), job=job)
    outcome["coverage_gaps"] = scan_ctx["coverage"].get("gaps", [])
    job.progress("export", 1, 1, "Reports written")
    return JobResult(command="scan" if scan_ctx["mode"] == "active" else "passive",
                     data={"hosts": data, "scan": scan_ctx, "iec62443": iec62443.assess(data, scan_ctx)},
                     artifacts=artifacts,
                     output_format=out_format, outcome=outcome)


@_isolated
def scan_job(args, job, on_report=None):
    """Run an active scan: guardrails, discovery, fingerprint, risk, export.

    Headless: writes nothing to stdout/stderr itself. Log lines go through
    job.log. When given, on_report(data, scan_ctx) is called at the point
    where a console table would be shown (the CLI wrapper passes it).
    """

    job.check_cancelled()
    config = _job_config(args, job)

    # --- scan profile (CLI > explicit config value > profile) ---
    try:
        settings = profiles.resolve(config, cli_profile=args.profile, cli_workers=args.workers)
    except ValueError as e:
        raise EngineError(str(e))

    cve_config = _cve_config(config, args)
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

    inventory_path = getattr(args, "snmp_inventory", None)
    # --- dry run: show the plan, touch nothing ---
    if args.dry_run:
        local_ips = get_local_ips() if exclude_self else set()
        steps = plan.build_plan(
            args.target, settings, config, exclude, args.udp, local_ips,
            cve_config.get("live_lookup"),
            config["scan"]["tcp_ports"], config["scan"]["udp_ports"],
            deep_inspection=deep_mode,
        )
        if inventory_path:
            steps.append({"step": "Attach existing SNMP monitoring inventory",
                          "when": "local JSON, matched by IP after assessment, no additional requests",
                          "command": None})
        text = plan.format_plan(steps, settings, scope_info, exclude, local_ips)
        job.log(text)
        return JobResult(command="scan", data={"plan": text}, output_format="dry-run")

    inventory = None
    if inventory_path:
        try:
            inventory = snmp_inventory.load(inventory_path)
        except ValueError as exc:
            _refuse(config, args, str(exc))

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

        data = _assess_inventory(data, cve_config, args, job)

        scan_ctx = {
            "tool_version": __version__,
            "mode": "active",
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
        if inventory is not None:
            summary = snmp_inventory.attach(data, inventory)
            scan_ctx["snmp_inventory"] = summary
            runner.log_event("snmp_inventory_import", **summary)
            job.log(f"[+] SNMP monitoring export matched {summary['matched_hosts']} host(s) by IP "
                    f"from {summary['records']} record(s). No additional requests.")
        result = _finish_inventory(data, scan_ctx, config, args, job, on_report)

        runner.log_event(
            "scan_end", hosts_discovered=len(hosts), hosts_reported=len(data),
            commands_run=runner.command_count(),
        )
        if audit_path:
            job.log(f"[+] Audit log: {audit_path}")
    finally:
        runner.reset()

    return result


@_isolated
def passive_job(args, job, on_report=None):
    """Analyse a capture with the shared assessment and reporting pipeline."""
    job.check_cancelled()
    config = _job_config(args, job)
    cve_config = _cve_config(config, args)
    scope = config.get("scope", {}).get("allowed") or None

    capture_path = Path(args.pcap)
    if not capture_path.is_file():
        raise EngineError(f"Capture file not found: {capture_path}")

    started = datetime.now().astimezone().isoformat(timespec="seconds")
    job.log(f"[+] Passive discovery: {capture_path}")
    job.log("[+] No device probes are sent. Reading previously captured traffic.")

    try:
        before = capture_path.stat()
        capture = passive.read_capture(capture_path, scope=scope, check_cancelled=job.check_cancelled)
        data = capture["hosts"]
        capture_hash = evidence.fingerprint(capture_path, job.check_cancelled)
        after = capture_path.stat()
        if (before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_ino, after.st_size, after.st_mtime_ns):
            raise EngineError("Capture changed during analysis. Use a closed capture file.")
    except (pcap.PcapError, OSError) as e:
        raise EngineError(str(e))

    quality = capture["quality"]
    counted = quality["decoded"]
    job.log(passive.quality_line(quality))
    if not data or on_report is None:
        for warning in quality["warnings"]:
            job.log(f"[!] Capture quality: {warning}")

    if not data:
        raise EngineError(
            f"{counted} packet(s) read, no hosts found. Passive mode needs a copy "
            "of segment traffic (mirror/SPAN port or a tap).",
            code=1,
        )

    job.log(f"[+] {counted} packet(s) analysed, {len(data)} host(s) observed")

    data = _assess_inventory(enrich(data), cve_config, args, job)

    summary = passive.capture_summary(counted, data)
    summary["quality"] = quality
    if "communications" in capture:
        summary["communications"] = capture["communications"]
        job.log(f"[+] Recorded {len(capture['communications']['flows'])} directional service observations.")
    tcp_ports = sorted({p["port"] for h in data for p in h["ports"] if p.get("transport") == "tcp"})
    udp_ports = sorted({p["port"] for h in data for p in h["ports"] if p.get("transport") == "udp"})

    scan_ctx = {
        "tool_version": __version__,
        "nmap_version": None,
        "operator": runner.current_user(),
        "target": str(capture_path),
        "mode": "passive",
        "started": started,
        "finished": datetime.now().astimezone().isoformat(timespec="seconds"),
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
        "capture_digest": capture_hash,
    }

    return _finish_inventory(data, scan_ctx, config, args, job, on_report, flows=capture["flows"])


@_isolated
def storage_job(args, job):
    from . import maintenance
    job.check_cancelled()
    try:
        data = maintenance.execute(OUTPUT_DIR, args, job)
    except (OSError, sqlite3.Error, ValueError) as exc:
        raise EngineError(f"Storage operation failed: {exc}") from exc
    job.log(json.dumps(data, indent=2))
    return JobResult(command="storage", data=data, output_format="json")


def history_job(args, job):
    """List, inspect, migrate or visualize a recorded inventory."""
    job.check_cancelled()
    source, out = getattr(args, "migrate", None), getattr(args, "out", None)
    selected = getattr(args, "communications", None)
    graph = getattr(args, "topology", None)
    sequence = getattr(args, "playback", None)
    against = getattr(args, "against", None)
    if sequence is not None:
        from . import playback, topology
        if not sequence or any(value is not None for value in (graph, source, selected)):
            raise EngineError("Use --playback separately from other history actions.")
        try:
            path = history.find_snapshot(sequence)
            baseline = history.find_snapshot(against) if against else None
            data = playback.build(path, against=baseline, limit=getattr(args, "limit", 20),
                                  check=job.check_cancelled)
            if not out:
                return JobResult(command="history", data=data, output_format="json")
            topology.write_html(data, Path(out))
        except (ValueError, OSError, RecursionError) as exc:
            raise EngineError(f"Could not prepare playback: {exc}") from exc
        job.artifact("playback", str(out))
        return JobResult(command="history", data={"snapshots": [f["snapshot"] for f in data["frames"]],
                         "path": str(out)}, output_format="html", artifacts=[{"kind": "playback", "path": str(out)}])
    if against is not None:
        raise EngineError("Use --against with --playback.")
    if graph is not None:
        from . import topology
        if not graph or not out or selected is not None or source is not None:
            raise EngineError("Use history --topology SOURCE --out NEW.html separately.")
        try:
            path = history.find_snapshot(graph)
            snap = history.load_current_snapshot(path)
            job.check_cancelled()
            count = topology.export(snap, path.name, Path(out))
        except (ValueError, OSError) as exc:
            raise EngineError(f"Could not export topology: {exc}") from exc
        job.artifact("topology", str(out))
        job.log(f"[+] Wrote interactive topology to {out} ({count} recorded rows)")
        return JobResult(command="history", data={"snapshot": str(path), "communication_count": count},
                         artifacts=[{"kind": "topology", "path": str(out)}], output_format="html")
    if selected is not None:
        if source is not None or out is not None:
            raise EngineError("Use --communications separately from --migrate and --out.")
        try:
            path = history.find_snapshot(selected)
            snap = history.load_current_snapshot(path)
        except (ValueError, OSError) as exc:
            raise EngineError(f"Could not read snapshot: {exc}") from exc
        job.check_cancelled()
        scan = snap.get("scan") or {}
        data = {"snapshot": path.name, "snapshot_id": snap["snapshot_id"], "mode": scan.get("mode"),
                "communication_count": snap["communication_count"],
                "protocol_hosts": communications.protocol_counts(scan),
                "communications": communications.projection(scan)}
        from . import policy_view
        data["policy"] = policy_view.project(scan, data["communications"])
        return JobResult(command="history", data=data, output_format="json")
    if source is not None or out is not None:
        if not source or not out:
            raise EngineError("Use history --migrate SOURCE --out NEW.json together.")
        try:
            result = history.migrate_copy(history.find_snapshot(source), out)
        except (OSError, ValueError) as exc:
            raise EngineError(f"Could not migrate snapshot: {exc}") from exc
        job.log(f"[+] Migrated schema {result['from_version']} to {result['schema_version']}: {out}")
        job.artifact("snapshot", str(out))
        return JobResult(command="history", data=result,
                         artifacts=[{"kind": "snapshot", "path": str(out)}], output_format="json")

    snapshots = history.list_snapshots()
    limit = getattr(args, "limit", 20)
    entries, errors = [], []
    if not snapshots:
        job.log("[-] No saved snapshots yet. Run a scan first.")
    else:
        job.log(f"[+] {len(snapshots)} snapshot(s) found (showing up to {limit}, most recent first):")
    for path in list(reversed(snapshots))[:limit]:
        job.check_cancelled()
        try:
            raw = history.load_snapshot(path)
            snap = history.migrate_snapshot(raw)
        except (OSError, ValueError) as exc:
            errors.append({"path": str(path), "error": str(exc)})
            job.log(f"[-] Skipping unreadable snapshot {path}: {exc}", level="stderr")
            continue
        high = sum(1 for h in snap["hosts"] if h.get("risk_severity") in ("Critical", "High"))
        timestamp = snap.get("timestamp", path.stem)
        entries.append({"timestamp": timestamp, "hosts": snap["host_count"],
                        "high_severity": high, "path": str(path),
                        "communication_count": snap["communication_count"],
                        "schema_version": raw.get("schema_version", 0)})
        count = snap["communication_count"]
        if count is not None:
            job.log(f"  {count} recorded communication row(s) for {timestamp}")
        job.log(f"  {timestamp}  |  {snap['host_count']} host(s)  |  {high} Critical/High  |  {path}")
    data = {"total": len(snapshots), "snapshots": entries}
    if errors:
        data["errors"] = errors
    return JobResult(command="history", data=data, output_format="table")


def diff_job(args, job):
    """Compare two saved snapshots (default: the two most recent)."""

    job.check_cancelled()
    if reviews.approved(args.from_snapshot):
        snapshots = history.list_snapshots()
        if not args.to_snapshot and not snapshots:
            raise EngineError("Specify --to or save a snapshot first.")
        old_path, new_path = args.from_snapshot, args.to_snapshot or snapshots[-1]
    elif args.from_snapshot and args.to_snapshot:
        old_path, new_path = Path(args.from_snapshot), Path(args.to_snapshot)
    else:
        snapshots = history.list_snapshots()
        if len(snapshots) < 2:
            raise SnapshotUnavailable(
                "Need at least 2 saved snapshots to diff "
                f"(found {len(snapshots)}). Run a scan at least twice first.",
                code=1,
            )
        old_path, new_path = snapshots[-2], snapshots[-1]

    try:
        if not isinstance(new_path, Path):
            new_path = history.find_snapshot(new_path)
        new_snap = history.load_current_snapshot(new_path)
        diff, old_ts = compare_reference(old_path, new_snap)
    except FileNotFoundError as e:
        error = EngineError if reviews.approved(args.from_snapshot) else SnapshotUnavailable
        raise error(f"Snapshot file not found: {e}") from e
    except (OSError, ValueError) as e:
        raise EngineError(f"Could not read snapshot: {e}")

    job.log(f"[+] Comparing {old_path} -> {new_path}")
    data = dict(diff)
    data["baseline_timestamp"] = old_ts
    data["latest_timestamp"] = new_snap.get("timestamp")

    return JobResult(command="diff", data=data, output_format="json")


def drift_export_lines(result, fmt):
    """Render only the requested drift payload, independent of job logs."""
    if fmt == "json":
        yield json.dumps(result, indent=2, default=str)
    elif fmt == "csv":
        yield alerting.events_csv(result["events"], result.get("review")).rstrip("\r\n")
    else:
        yield from drift.format_lines(result)


def drift_job(args, job):
    """Prioritised changes between two snapshots (default: two most recent)."""

    job.check_cancelled()
    snapshots = history.list_snapshots()

    if not args.baseline and len(snapshots) < 2:
        raise EngineError("Need at least 2 saved snapshots to compare, or pass --baseline.", code=1)
    if not args.latest and not snapshots:
        raise EngineError("Specify --latest or save a snapshot first.", code=1)
    try:
        latest_path = history.find_snapshot(args.latest) if args.latest else snapshots[-1]
        new_snapshot = history.load_current_snapshot(latest_path)
        diff, baseline_ts = compare_reference(args.baseline or snapshots[-2], new_snapshot)
    except (OSError, ValueError) as e:
        raise EngineError(f"Could not read snapshot: {e}") from e

    new_hosts = new_snapshot["hosts"]
    result = diff.get("reviewed_drift") or drift.analyse(diff, new_hosts)
    latest_ts = new_snapshot.get("timestamp", latest_path.name)
    context = "stderr" if args.format in ("json", "csv") else "info"
    job.log(f"[+] Baseline: {baseline_ts}", level=context)
    job.log(f"[+] Latest:   {latest_ts} ({len(new_hosts)} host(s))", level=context)

    if args.format == "csv":
        for reason in result.get("limitations", []):
            job.log(f"[i] Limited comparison: {reason}", level="stderr")
    for line in drift_export_lines(result, args.format):
        job.log(line)

    notification = deliver_drift_alert(result, args, baseline_ts=baseline_ts,
                                       host_count=len(new_hosts), job=job)

    data = {"baseline": baseline_ts, "latest": latest_ts, "drift": result}
    if result.get("review"):
        data["latest_file"] = str(latest_path)
    return JobResult(command="drift", data=data, output_format=args.format,
                     outcome=_drift_outcome(result, getattr(args, "fail_on", "none"), notification))


def report_comparison(args, snap):
    if args.no_diff:
        raise EngineError("--baseline and --no-diff cannot be used together.")
    try:
        return compare_reference(args.baseline, snap)
    except (OSError, ValueError) as e:
        raise EngineError(str(e)) from e


@_isolated
def report_job(args, job):
    """Render HTML or PDF reports from a saved snapshot, with no rescan."""

    job.check_cancelled()
    snapshots = history.list_snapshots()

    if args.snapshot:
        path = Path(args.snapshot)
    elif snapshots:
        path = snapshots[-1]
    else:
        raise SnapshotUnavailable("No saved snapshots yet. Run a scan first.", code=1)

    try:
        snap = history.load_current_snapshot(path)
    except FileNotFoundError:
        raise SnapshotUnavailable(f"Snapshot file not found: {path}")
    except json.JSONDecodeError as e:
        raise SnapshotUnavailable(f"Snapshot is not valid JSON ({path}): {e}") from e
    except (OSError, ValueError) as e:
        raise EngineError(f"Cannot read snapshot {path}: {e}") from e

    hosts = snap.get("hosts", [])
    scan_ctx = snap.get("scan")

    diff = prev_ts = None
    comparison = None
    if getattr(args, "baseline", None):
        diff, prev_ts = report_comparison(args, snap)
        comparison = f"Explicit baseline {args.baseline}"
    elif not args.no_diff:
        diff, prev_ts, comparison = report_context.automatic(snap, path)

    fmt, out = _report_destination(args, "report.html")
    hosts = [components.view(host) for host in hosts]
    reports = _export_reports(hosts, out, fmt, scan_ctx=scan_ctx, diff=diff,
                              previous_timestamp=prev_ts, snapshot_timestamp=snap.get("timestamp"),
                              comparison=comparison, show_changes=not args.no_diff,
                              review=report_context.review(snap, path))
    for artifact in reports:
        job.artifact(**artifact)

    return JobResult(command="report",
                     data={"path": str(out), "executive_path": reports[1]["path"],
                           "snapshot": str(path), "hosts": len(hosts),
                           "component_hosts": [{"ip": h["ip"], "component_inventory": h["component_inventory"]}
                                               for h in hosts if h.get("component_inventory")],
                           "protocol_hosts": [{"ip": h["ip"], "protocol_evidence": h["protocol_evidence"]}
                                              for h in hosts if h.get("protocol_evidence")],
                           "iec62443": iec62443.assess(hosts, scan_ctx)},
                     artifacts=reports, output_format=fmt)


@_isolated
def demo_job(args, job):
    """Generate demonstration reports from synthetic data."""
    job.check_cancelled()
    fmt, path = _report_destination(args, "demonstration_ot_recon_report.html")
    hosts, scan_ctx = demo.build_demo_data()
    reports = _export_reports(hosts, path, fmt, scan_ctx=scan_ctx)
    for artifact in reports:
        job.artifact(**artifact)
    job.log(f"[+] Demonstration report written to {path} ({len(hosts)} synthetic asset(s))")
    return JobResult(command="demo",
                     data={"path": str(path), "executive_path": reports[1]["path"], "hosts": len(hosts),
                           "iec62443": iec62443.assess(hosts, scan_ctx)},
                     artifacts=reports, output_format=fmt)
