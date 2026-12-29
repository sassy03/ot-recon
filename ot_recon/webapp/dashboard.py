"""Local dashboard projections and explicit operator decisions."""

import sqlite3
from types import SimpleNamespace

from datetime import datetime, timezone

from flask import Blueprint, jsonify, request, send_file

from ot_recon.core import assets, communications, components, dispositions, engine, findings, history, playback, remediation, topology

dashboard = Blueprint("dashboard", __name__, url_prefix="/api/dashboard")
HOST_FIELDS = ("component_inventory", "ip", "type", "vendor", "model", "firmware", "zone", "protocols",
               "risk_severity", "risk_score", "confidence", "coverage", "summary")


@dashboard.after_request
def private(response):
    response.headers["Cache-Control"] = "private, no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


def _files(directory, *extensions):
    # Match only enumerated direct children. Never construct a path from input.
    if directory.is_symlink() or not directory.is_dir():
        return
    for path in directory.iterdir():
        if path.suffix.lower() in extensions and not path.is_symlink() and path.is_file():
            yield path


def _summary(path):
    snapshot = history.load_current_snapshot(path)
    scan = snapshot.get("scan") or {}
    hosts = snapshot["hosts"]
    return {
        "name": path.name, "path": str(path), "timestamp": snapshot.get("timestamp") or path.stem,
        "mode": scan.get("mode") or "unknown", "target": scan.get("target"),
        "hosts": len(hosts), "communication_count": snapshot["communication_count"],
        "high": sum(h.get("risk_severity") in ("Critical", "High") for h in hosts),
        "unrated": sum(h.get("risk_severity") not in
                       ("Critical", "High", "Medium", "Low", "Info", "None") for h in hosts),
    }


@dashboard.get("")
def overview():
    limit = request.args.get("limit", "30")
    if limit not in ("10", "30", "90"):
        return jsonify(error="Choose 10, 30 or 90 snapshots."), 400
    entries, skipped, reports = [], [], []
    paths = sorted(_files(history.HISTORY_DIR, ".json"), reverse=True)
    for path in paths[:int(limit)]:
        try:
            entries.append(_summary(path))
        except (OSError, ValueError, RecursionError):
            skipped.append(path.name)
    for path in _files(engine.OUTPUT_DIR, ".html", ".pdf"):
        try:
            stat = path.stat()
        except OSError:
            continue
        reports.append({"name": path.name, "bytes": stat.st_size,
                        "modified": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat()})
    reports.sort(key=lambda item: item["modified"], reverse=True)
    return jsonify(snapshots=entries, total=len(paths), skipped=skipped, reports=reports)


@dashboard.get("/playback")
def playback_view():
    files = {p.name: p for p in _files(history.HISTORY_DIR, ".json")}
    name, earlier = request.args.get("name"), request.args.get("against")
    if name not in files or (earlier and earlier not in files):
        return jsonify(error="Select saved snapshots from local history."), 404
    try:
        limit = int(request.args.get("limit", "20"))
        return jsonify(playback.build(files[name], against=files.get(earlier), limit=limit))
    except ValueError as exc:
        return jsonify(error=str(exc)), 422
    except (OSError, RecursionError):
        return jsonify(error="Unreadable snapshot. Refresh the dashboard."), 422


@dashboard.get("/topology")
@dashboard.get("/inventory")
def inventory():
    name = request.args.get("name")
    for path in _files(history.HISTORY_DIR, ".json"):
        if path.name == name:
            try:
                snapshot = history.load_current_snapshot(path)
            except (OSError, ValueError, RecursionError):
                return jsonify(error="Unreadable snapshot. Refresh the dashboard."), 422
            if request.path.endswith("/topology"):
                return jsonify(topology.project(snapshot, name))
            scan = snapshot.get("scan") or {}
            return jsonify(
                hosts=[{k: h[k] for k in HOST_FIELDS if k in h}
                       for h in map(components.view, snapshot["hosts"])],
                mode=scan.get("mode"), communications=communications.projection(scan),
            )
    return jsonify(error="Snapshot unavailable. Refresh the dashboard."), 404


@dashboard.get("/findings")
def finding_center():
    site, name = request.args.get("site"), request.args.get("name")
    if bool(site) == bool(name):
        return jsonify(error="Select one site or one snapshot."), 400
    try:
        if site:
            return jsonify(findings.site_view(site))
        path = next((p for p in _files(history.HISTORY_DIR, ".json") if p.name == name), None)
        if not path or path.stat().st_nlink != 1:
            return jsonify(error="Snapshot unavailable."), 404
        return jsonify(findings.snapshot_view(history.load_current_snapshot(path), name))
    except (KeyError, IndexError, ValueError, TypeError, AttributeError, RecursionError):
        return jsonify(error="Unreadable assessment data."), 422
    except LookupError:
        return jsonify(error="Site unavailable."), 404
    except (sqlite3.Error, OSError):
        return jsonify(error="Finding records unavailable. Check local storage."), 503


@dashboard.post("/findings/remediation")
def save_remediation():
    if not request.headers.get("X-OT-Token"):
        return jsonify(error="Token header required."), 401
    if request.content_length is None or request.content_length > 32768:
        return jsonify(error="Invalid decision size."), 413
    data = request.get_json(silent=True)
    required = {"site", "id", "finding", "revision", "owner", "state", "note"}
    if (not isinstance(data, dict) or set(data) - {"until", "due", "observation"} != required
            or type(data.get("observation")) is not int
            or any(not isinstance(data[k], str) or not data[k].strip() or "\0" in data[k]
                   or len(data[k]) > 2000 for k in required)
            or any(data.get(k) is not None and not isinstance(data[k], str) for k in ("until", "due"))):
        return jsonify(error="Supply a current finding, owner, state and rationale."), 400
    if not assets.DATABASE.exists() or assets.DATABASE.is_symlink():
        return jsonify(error="Registry unavailable."), 404
    try:
        args = SimpleNamespace(action="disposition", until=data.get("until"), due=data.get("due"),
                               observation=data["observation"], remediation_revision=data["revision"],
                               **{k: data[k].strip() for k in required if k != "revision"})
        remediation.execute(args)
        return jsonify(saved=True), 201
    except remediation.StaleRemediation as exc:
        return jsonify(error=str(exc)), 409
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    except (sqlite3.Error, OSError):
        return jsonify(error="Cannot save remediation. Check the local registry."), 503


@dashboard.get("/quality")
def assessment_quality():
    name = request.args.get("name")
    for path in _files(history.HISTORY_DIR, ".json"):
        if path.name == name:
            try:
                snapshot = history.load_current_snapshot(path)
                return jsonify(dispositions.assessment(snapshot, name))
            except (OSError, ValueError, RecursionError, TypeError, AttributeError, KeyError):
                return jsonify(error="Unreadable snapshot. Refresh the dashboard."), 422
    return jsonify(error="Snapshot unavailable. Refresh the dashboard."), 404


@dashboard.post("/quality/dispositions")
def save_disposition():
    if not request.headers.get("X-OT-Token"):
        return jsonify(error="Token header required."), 401
    if request.content_length is None or request.content_length > 32768:
        return jsonify(error="Invalid decision size."), 413
    payload = request.get_json(silent=True)
    name = request.args.get("name")
    try:
        path = next((p for p in _files(history.HISTORY_DIR, ".json") if p.name == name), None)
        if not path or path.stat().st_nlink != 1:
            return jsonify(error="Snapshot unavailable. Refresh the dashboard."), 404
        snapshot = history.load_current_snapshot(path)
    except (OSError, ValueError, RecursionError):
        return jsonify(error="Unreadable snapshot. Refresh the dashboard."), 422
    try:
        return jsonify(dispositions.record(snapshot, name, payload)), 201
    except dispositions.StaleDecision as exc:
        return jsonify(error=str(exc)), 409
    except (UnicodeError, RecursionError):
        return jsonify(error="Invalid decision data."), 400
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    except (sqlite3.Error, OSError):
        return jsonify(error="Cannot save the decision. Check the local review journal."), 503


@dashboard.get("/report")
def download():
    name = request.args.get("name")
    for path in _files(engine.OUTPUT_DIR, ".html", ".pdf"):
        if path.name == name:
            try:
                return send_file(path.absolute(), as_attachment=True, mimetype="application/octet-stream",
                                 download_name=path.name, conditional=False)
            except OSError:
                break
    return jsonify(error="Report unavailable. Refresh the dashboard."), 404
