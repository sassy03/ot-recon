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
from datetime import datetime
from pathlib import Path

from ot_recon.core import guardrails, runner, tags
from ot_recon.core.config import load_config
from ot_recon.core.jobs import JobResult
from ot_recon.core.paths import AUDIT_DIR, OUTPUT_DIR


class EngineError(Exception):
    """A run that cannot start or cannot finish. CLI prints it as '[-] ...'."""

    def __init__(self, message, code=2):
        super().__init__(message)
        self.code = code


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
            if not vendor:
                raise EngineError(
                    f"No readable Siemens S7 or Rockwell EtherNet/IP identity from {addr}.",
                    code=1,
                )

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
