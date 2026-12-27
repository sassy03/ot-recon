"""Authenticated, output-root-only Report and Evidence Center."""
import re
import sqlite3

from flask import Blueprint, jsonify, request, send_file

from ot_recon.core import artifacts, engine

center = Blueprint("artifacts", __name__, url_prefix="/api/artifacts")


@center.errorhandler(sqlite3.Error)
@center.errorhandler(OSError)
def unavailable(exc):
    return jsonify(error="Artifact or index unavailable. Refresh and retry."), 503


@center.get("")
def library():
    return jsonify(artifacts=artifacts.listing(engine.OUTPUT_DIR))


@center.get("/download")
@center.post("")
def operate():
    data = request.args if request.method == "GET" else request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="Expected JSON object."), 400
    root = engine.OUTPUT_DIR
    for path, version, _ in artifacts.files(root):
        if path.name != data.get("name"):
            continue
        if version != data.get("version"):
            return jsonify(error="File changed. Refresh the library."), 409
        if request.method == "GET":
            return send_file(path.absolute(), as_attachment=True, conditional=False,
                             mimetype="application/octet-stream", download_name=path.name)
        action = data.get("action")
        expected = data.get("expected")
        if expected is not None and (not isinstance(expected, str)
                                     or not re.fullmatch("[0-9a-fA-F]{64}", expected)):
            return jsonify(error="Supply 64 hexadecimal SHA-256 digits."), 400
        if action not in ("verify", "archive", "restore", "delete"):
            return jsonify(error="Unknown artifact action."), 400
        try:
            return jsonify(artifacts.update(root, path, version, action,
                                            expected and expected.lower(), data.get("confirmation")))
        except artifacts.Conflict as exc:
            return jsonify(error=str(exc)), 409
    return jsonify(error="Artifact unavailable."), 404
