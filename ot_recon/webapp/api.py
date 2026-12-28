# ot_recon/webapp/api.py
#
# Localhost JSON API for the OT-Recon web UI.
#
# Every job runs through the same engine functions as the CLI
# (engine.<command>_job) and the same argparse parser, so the guardrails and
# input checks behave the same way. Jobs run one at a time on a background
# thread (core/jobs.JobManager); the page polls the event list for live log
# lines and progress.
#
# Security: the caller must supply the random token printed at startup.
# The server itself always binds to 127.0.0.1 (see server.py).

import argparse
from importlib.util import find_spec
import secrets
import sqlite3
from pathlib import Path

from flask import Flask, Response, jsonify, request, send_from_directory

from ot_recon.core import engine, jobs, monitor
from ot_recon.core.job_history import JobHistory
from ot_recon import __version__
from ot_recon.main import build_parser
from ot_recon.webapp.commands import COMMANDS, actions, manifest, parsers
from ot_recon.webapp.dashboard import dashboard
from ot_recon.webapp.artifacts import center
from ot_recon.webapp.registry import registry
from ot_recon.webapp.governance import governance
from ot_recon.webapp import notifications
from ot_recon.webapp.settings import settings, bind_site
from ot_recon.core.config_store import Conflict

STATIC_DIR = Path(__file__).with_name("static")


class _WebParser(argparse.ArgumentParser):
    # Request parsing can overlap a running job that owns stdout and stderr.
    def error(self, message):
        raise ValueError(message)

    def print_help(self, file=None):
        raise ValueError("Use the workflow help panel for command options.")


def _engine_job(command):
    """Resolve at call time so tests can patch engine.<command>_job."""
    return getattr(engine, f"{command}_job")


def parse_command_args(command, args):
    """Build the argparse namespace for one command from a list of CLI args.

    Raises ValueError with the parser message when the arguments are invalid.
    """

    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise ValueError("args must be a list of strings")

    if command not in COMMANDS:
        raise ValueError("Unsupported web command.")
    parser = build_parser(parser_class=_WebParser)
    actions(parsers(parser)[command], command)
    ns = parser.parse_args([command] + args)

    if ns.command != command:
        raise ValueError(f"unexpected command: {ns.command}")

    return ns


def create_app(token, manager=None):
    app = Flask(__name__, static_folder=str(STATIC_DIR), static_url_path="/static")
    app.json.default = str
    app.register_blueprint(dashboard)
    app.register_blueprint(center)
    app.register_blueprint(registry)
    app.register_blueprint(governance)
    app.register_blueprint(settings)
    try:
        routes = notifications.destinations()
        policy_error = None
    except ValueError as exc:
        routes, policy_error = {}, str(exc)
    manager = manager or jobs.JobManager(JobHistory(engine.OUTPUT_DIR))

    @app.errorhandler(jobs.HistoryUnavailable)
    def unavailable_history(exc):
        return jsonify(error=str(exc)), 503

    @app.after_request
    def private_jobs(response):
        if request.path.startswith(("/api/jobs", "/api/monitor")):
            response.headers["Cache-Control"] = "private, no-store"
        return response

    app.config["OT_TOKEN"] = token
    app.config["OT_MANAGER"] = manager

    def authorized():
        supplied = request.headers.get("X-OT-Token") or request.args.get("token") or ""
        return secrets.compare_digest(supplied.encode("utf-8"), token.encode("utf-8"))

    @app.before_request
    def _require_token():
        if request.path.startswith("/static/") or request.path == "/api/health":
            return None
        if not authorized():
            return jsonify({"error": "unauthorized"}), 401
        return None

    live = monitor.Service()

    @app.errorhandler(monitor.MonitorError)
    def monitor_error(exc):
        return jsonify(error=str(exc)), 400

    @app.get("/api/monitor/interfaces")
    def interfaces():
        return jsonify(interfaces=sorted(monitor.counters()))

    @app.get("/api/monitor")
    def monitor_status():
        return jsonify(live.status())

    @app.post("/api/monitor/start")
    def monitor_start():
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or set(body) - {"interface", "interval", "duration"}:
            return jsonify(error="Invalid monitor options."), 400
        return jsonify(live.start(interface=body.get("interface"), interval=body.get("interval", monitor.INTERVAL),
                                  duration=body.get("duration", monitor.DURATION))), 202

    @app.post("/api/monitor/stop")
    def monitor_stop():
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return jsonify(error="Supply the monitor session ID."), 400
        return jsonify(live.stop(body.get("id"))), 202

    @app.get("/")
    def index():
        return send_from_directory(STATIC_DIR, "index.html")

    @app.get("/api/health")
    def health():
        return jsonify({"status": "ok"})

    @app.get("/api/commands")
    def command_info():
        packages = ("flask", "requests", "pycomm3", "gooey")
        return jsonify(version=__version__, commands=manifest(),
                       packages={name: find_spec(name) is not None for name in packages})

    @app.get("/api/notifications")
    def notification_names():
        return jsonify(names=sorted(routes or {}), error=policy_error, restricted=routes is not None)

    @app.post("/api/jobs")
    def start_job():
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return jsonify(error="Expected a JSON object."), 400
        command = body.get("command")
        if command not in COMMANDS:
            return jsonify({"error": "command must be one of: " + ", ".join(COMMANDS)}), 400

        raw_args = body.get("args", [])
        try:
            ns = parse_command_args(command, raw_args)
            notifications.bind(ns, routes)
            if "managed" in body:
                bind_site(ns, body["managed"])
        except Conflict as e:
            return jsonify(error=str(e)), 409
        except (OSError, sqlite3.Error):
            return jsonify(error="Managed configuration unavailable."), 503
        except ValueError as e:
            return jsonify({"error": str(e)}), 400

        work = _engine_job(command)
        try:
            job = manager.submit(
                command, {"args": [] if getattr(ns, "webhook", None) else raw_args,
                          "retain_result": command != "tags" and not getattr(ns, "no_history", False)},
                lambda j: engine.run_indexed(work, ns, j),
            )
        except jobs.HistoryUnavailable:
            raise
        except RuntimeError as e:
            return jsonify({"error": str(e)}), 409

        return jsonify({"id": job.id, "status": job.status}), 202

    def _lookup(job_id):
        job = manager.get(job_id)
        if job is None:
            return None, (jsonify({"error": "job not found"}), 404)
        return job, None

    @app.get("/api/jobs")
    def list_jobs():
        return jsonify(jobs=manager.summaries())

    @app.get("/api/jobs/<job_id>")
    def job_info(job_id):
        job, error = _lookup(job_id)
        if error:
            return error
        return jsonify(job.summary())

    @app.get("/api/jobs/<job_id>/events")
    def job_events(job_id):
        job, error = _lookup(job_id)
        if error:
            return error
        try:
            after = int(request.args.get("after", 0))
        except ValueError:
            return jsonify({"error": "after must be an integer"}), 400
        return jsonify({
            "events": [e.to_dict() for e in job.events(after)],
            "cancel_requested": job.cancelled, "restored": job.restored,
            "history_error": job.history_error,
            "status": job.status,
            "error": job.error, "outcome": job.outcome,
        })

    @app.get("/api/jobs/<job_id>/result")
    def job_result(job_id):
        job, error = _lookup(job_id)
        if error:
            return error
        return jsonify({
            "status": job.status,
            "error": job.error, "outcome": job.outcome,
            "result": job.result.to_dict() if job.result is not None else None,
            "restored": job.restored, "history_error": job.history_error,
        })

    @app.get("/api/jobs/<job_id>/drift-export")
    def drift_export(job_id):
        job, error = _lookup(job_id)
        if error:
            return error
        if job.status != "done" or job.command != "drift" or not job.result:
            return jsonify(error="A completed drift job is required."), 409
        fmt = job.result.output_format
        extension, mime = {"text": ("txt", "text/plain"), "csv": ("csv", "text/csv"),
                           "json": ("json", "application/json")}[fmt]
        lines = engine.drift_export_lines(job.result.data["drift"], fmt)
        return Response("\n".join(lines) + "\n", mimetype=mime, headers={
            "Content-Disposition": f'attachment; filename="drift-{job.id}.{extension}"',
            "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff",
        })

    @app.post("/api/jobs/<job_id>/cancel")
    def cancel_job(job_id):
        job, error = _lookup(job_id)
        if error:
            return error
        if not manager.cancel(job):
            return jsonify({"error": "job already finished", "status": job.status}), 409
        return jsonify({"status": job.status, "cancel_requested": True})

    return app
