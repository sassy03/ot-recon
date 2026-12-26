"""Local, read-only projections for the authenticated dashboard."""

from datetime import datetime, timezone

from flask import Blueprint, jsonify, request, send_file

from ot_recon.core import components, engine, history, quality

dashboard = Blueprint("dashboard", __name__, url_prefix="/api/dashboard")
HOST_FIELDS = ("component_inventory", "ip", "type", "vendor", "model", "firmware", "zone", "protocols",
               "risk_severity", "risk_score", "confidence", "coverage", "summary")


@dashboard.after_request
def private(response):
    response.headers["Cache-Control"] = "private, no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


def _files(directory, extension):
    # Match only enumerated direct children. Never construct a path from input.
    if directory.is_symlink() or not directory.is_dir():
        return
    for path in directory.iterdir():
        if path.suffix.lower() == extension and not path.is_symlink() and path.is_file():
            yield path


def _summary(path):
    snapshot = history.load_current_snapshot(path)
    scan = snapshot.get("scan") or {}
    hosts = snapshot["hosts"]
    return {
        "name": path.name, "path": str(path), "timestamp": snapshot.get("timestamp") or path.stem,
        "mode": scan.get("mode") or "unknown", "target": scan.get("target"),
        "hosts": len(hosts),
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
    for path in _files(engine.OUTPUT_DIR, ".html"):
        try:
            stat = path.stat()
        except OSError:
            continue
        reports.append({"name": path.name, "bytes": stat.st_size,
                        "modified": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat()})
    reports.sort(key=lambda item: item["modified"], reverse=True)
    return jsonify(snapshots=entries, total=len(paths), skipped=skipped, reports=reports)


@dashboard.get("/inventory")
def inventory():
    name = request.args.get("name")
    for path in _files(history.HISTORY_DIR, ".json"):
        if path.name == name:
            try:
                snapshot = history.load_current_snapshot(path)
            except (OSError, ValueError, RecursionError):
                return jsonify(error="Unreadable snapshot. Refresh the dashboard."), 422
            return jsonify(hosts=[{k: h[k] for k in HOST_FIELDS if k in h}
                                  for h in map(components.view, snapshot["hosts"])])
    return jsonify(error="Snapshot unavailable. Refresh the dashboard."), 404


@dashboard.get("/quality")
def assessment_quality():
    name = request.args.get("name")
    for path in _files(history.HISTORY_DIR, ".json"):
        if path.name == name:
            try:
                return jsonify(quality.assess(history.load_current_snapshot(path)))
            except (OSError, ValueError, RecursionError, TypeError, AttributeError, KeyError):
                return jsonify(error="Unreadable snapshot. Refresh the dashboard."), 422
    return jsonify(error="Snapshot unavailable. Refresh the dashboard."), 404


@dashboard.get("/report")
def download():
    name = request.args.get("name")
    for path in _files(engine.OUTPUT_DIR, ".html"):
        if path.name == name:
            try:
                return send_file(path.absolute(), as_attachment=True, mimetype="application/octet-stream",
                                 download_name=path.name, conditional=False)
            except OSError:
                break
    return jsonify(error="Report unavailable. Refresh the dashboard."), 404
