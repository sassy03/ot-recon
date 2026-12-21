import csv
import json
import sqlite3
import sys
from types import SimpleNamespace

import pytest

from ot_recon import main
from ot_recon.core import alerting, drift, engine, history, reviews


IP = "10.0.0.1"
START = "2026-06-01T10:00:00Z"
END = "2026-06-01T11:00:00Z"


def decide(action, **options):
    fields = dict(name="line1", note="work order 123", snapshot=None, ip=None,
                  kind=None, start=START, end=END, event=None, window_id=None)
    return reviews.execute(SimpleNamespace(action=action, **{**fields, **options}))


@pytest.fixture
def pair(tmp_path, monkeypatch):
    monkeypatch.setattr(reviews, "DATABASE", tmp_path / "reviews.sqlite3")
    monkeypatch.setattr(history, "HISTORY_DIR", tmp_path / "history")
    monkeypatch.setattr(history, "_now_ts", lambda: "20260601_102000")
    monkeypatch.setattr(reviews.runner, "current_user", lambda: "engineer")
    meta = {"mode": "active", "target": IP, "tcp_ports": "102", "udp_scanned": False,
            "started": START, "finished": "2026-06-01T10:20:00Z"}
    old = history.save_snapshot([{"ip": IP, "firmware": "1"}], meta=meta)
    decide("approve", snapshot=old)
    latest = history.save_snapshot([{"ip": IP, "firmware": "2"}], meta=meta, keep=1)
    assert not old.exists()
    return latest


def verdict(path):
    diff, _ = reviews.compare("approved:line1", history.load_snapshot(path))
    return diff["reviewed_drift"]


def test_approval_retention_no_overwrite_and_revocation(pair):
    assert verdict(pair)["worst"] == "high"
    with pytest.raises(ValueError, match="already used"):
        decide("approve", snapshot=pair)
    assert decide("list")["baselines"][0]["approval"]["operator"] == "engineer"
    decide("revoke")
    with pytest.raises(ValueError, match="revoked"):
        verdict(pair)
    assert decide("show")["revoked"]


@pytest.mark.parametrize("start,end,status", [
    (START, "2026-06-01T10:01:00Z", "inside"),
    ("2026-06-01T12:00:00+02:00", "2026-06-01T12:01:00+02:00", "inside"),
    (END, END, "outside"), (START, END, "overlap"), (None, None, "unknown"),
])
def test_passive_uses_observation_interval_not_analysis_time(pair, start, end, status):
    window = decide("window", ip=IP, kind="firmware_change")
    snap = history.load_snapshot(pair)
    snap["scan"]["mode"] = "passive"
    snap["hosts"][0].update(first_seen=start, last_seen=end)
    diff, _ = reviews.compare("approved:line1", snap)
    event = diff["reviewed_drift"]["events"][0]
    assert event["maintenance"] == status
    assert event["window_ids"] == ([window["id"]] if status in {"inside", "overlap"} else [])


def test_window_scope_cancellation_and_validation(pair):
    decide("window", ip="10.0.0.2")
    decide("window", kind="new_port")
    assert verdict(pair)["events"][0]["maintenance"] == "no_window"
    window = decide("window")
    assert verdict(pair)["events"][0]["maintenance"] == "inside"
    decide("cancel", window_id=window["id"])
    assert verdict(pair)["events"][0]["maintenance"] == "no_window"
    for invalid in ({"start": END}, {"end": "2026-06-01T11:00:00"}, {"note": "  "}):
        with pytest.raises(ValueError):
            decide("window", **invalid)
    assert len(decide("show")["history"]) == 5


def test_acknowledgement_is_scoped_audited_and_does_not_change_threshold(pair):
    key = verdict(pair)["events"][0]["event_id"]
    decide("ack", snapshot=pair, event=key)
    result = verdict(pair)
    assert result["review"]["pending"] == 0
    assert result["events"][0]["acknowledgement"]["operator"] == "engineer"
    assert drift.at_least(result, "high")
    with pytest.raises(ValueError, match="already"):
        decide("ack", snapshot=pair, event=key)
    new = history.load_snapshot(pair)
    new["snapshot_id"] = "later"
    later = pair.with_name("later.json")
    later.write_text(json.dumps(new))
    assert verdict(later)["review"]["pending"] == 1
    with pytest.raises(ValueError, match="stale"):
        decide("ack", snapshot=later, event=key)
    decide("reopen", snapshot=pair, event=key)
    assert verdict(pair)["review"]["pending"] == 1
    assert [e["action"] for e in decide("show")["history"]] == ["approve", "ack", "reopen"]


def cli(monkeypatch, *argv):
    monkeypatch.setattr(sys, "argv", ["ot-recon", *map(str, argv)])
    main.main()


def test_cli_review_and_high_gate(pair, capsys, monkeypatch):
    capsys.readouterr()
    cli(monkeypatch, "review", "window", "--name", "line1", "--note", "test",
        "--start", START, "--end", END)
    assert json.loads(capsys.readouterr().out)["action"] == "window"
    args = ("drift", "--baseline", "approved:line1", "--latest", pair, "--format", "json")
    cli(monkeypatch, *args)
    event = json.loads(capsys.readouterr().out)["events"][0]
    assert event["maintenance"] == "inside"
    cli(monkeypatch, "review", "ack", "--name", "line1", "--snapshot", pair,
        "--event", event["event_id"], "--note", "verified")
    capsys.readouterr()
    with pytest.raises(SystemExit) as exc:
        cli(monkeypatch, *args, "--fail-on", "high")
    assert exc.value.code == 3
    assert json.loads(capsys.readouterr().out)["review"]["acknowledged"] == 1


def test_inline_event_matches_retained_snapshot_and_export(pair, tmp_path):
    latest = history.load_snapshot(pair)
    args = SimpleNamespace(compare="approved:line1", report_name="result", fail_on_drift="none")
    engine.export_outputs(latest["hosts"], latest["scan"], "json", args, output_dir=tmp_path)
    report = tmp_path / "result.json"
    event = json.loads(report.read_text())["scan"]["change_review"]["events"][0]
    saved = history.list_snapshots()[-1]
    assert latest["scan"]["change_review"]["events"][0] == event
    assert "change_review" not in history.load_snapshot(saved)["scan"]
    assert verdict(saved)["events"][0]["event_id"] == event["event_id"]
    decide("ack", snapshot=saved, event=event["event_id"])
    assert verdict(report)["review"]["acknowledged"] == 1


def test_missing_approved_reference_never_falls_back(pair, monkeypatch):
    for command in (("drift", "--baseline"), ("diff", "--from"), ("report", "--baseline")):
        with pytest.raises(SystemExit) as exc:
            cli(monkeypatch, *command, "approved:missing")
        assert exc.value.code == 2


def test_reports_and_alerts_keep_notes_local(pair, tmp_path, capsys, monkeypatch):
    note = "<script>alert('private')</script>"
    decide("window", note=note)
    key = verdict(pair)["events"][0]["event_id"]
    decide("ack", snapshot=pair, event=key, note=note)
    result = verdict(pair)
    public = alerting.drift_payload(result)
    assert public["review"]["acknowledged"] == 1
    assert public["events"][0]["acknowledged"]
    assert "private" not in json.dumps(public) and "engineer" not in json.dumps(public)
    assert result["events"][0]["acknowledgement"]["note"] == note
    assert key in " ".join(drift.format_lines(result))
    out = tmp_path / "review.html"
    cli(monkeypatch, "report", "--snapshot", pair, "--baseline", "approved:line1", "--out", out)
    page = out.read_text(encoding="utf-8")
    assert "Approved baseline" in page and key in page and "Acknowledged by engineer" in page
    assert note not in page and "&lt;script&gt;" in page
    cli(monkeypatch, "diff", "--from", "approved:line1", "--to", pair)
    assert key in capsys.readouterr().out
    cli(monkeypatch, "drift", "--baseline", "approved:line1", "--format", "csv")
    row = next(csv.DictReader(capsys.readouterr().out.splitlines()))
    assert row["event_id"] == key and row["maintenance"] == "inside"
    assert row["acknowledged"] == "True" and row["baseline"] == "line1"


def test_empty_review_still_names_approval(pair):
    latest = history.load_snapshot(pair)
    latest["hosts"][0]["firmware"] = "1"
    diff, _ = reviews.compare("approved:line1", latest)
    result = diff["reviewed_drift"]
    assert not result["events"]
    assert "Approved baseline line1" in drift.format_lines(result)[0]


def test_decision_retains_context_after_window_cancellation(pair):
    window = decide("window")
    key = verdict(pair)["events"][0]["event_id"]
    decide("ack", event=key, snapshot=pair)
    decide("cancel", window_id=window["id"])
    event = verdict(pair)["events"][0]
    assert event["maintenance"] == "no_window"
    assert event["acknowledgement"]["maintenance"] == "inside"
    assert event["acknowledgement"]["window_ids"] == [window["id"]]


def test_ambiguous_inventory_refused_before_approval(pair):
    snap = history.load_snapshot(pair)
    snap["hosts"] *= 2
    snap["host_count"] = len(snap["hosts"])
    pair.write_text(json.dumps(snap))
    with pytest.raises(ValueError, match="one host"):
        decide("approve", name="duplicate", snapshot=pair)
    assert len(decide("list")["baselines"]) == 1


def test_damaged_baseline_rejected(pair):
    db = sqlite3.connect(reviews.DATABASE)
    try:
        with db:
            db.execute("UPDATE baselines SET snapshot='{}'")
    finally:
        db.close()
    with pytest.raises(ValueError, match="integrity"):
        verdict(pair)


def test_observed_attribute_interval_and_nanosecond_end(pair):
    first = "2026-06-01T10:00:00.000000001Z"
    end = "2026-06-01T10:00:00.000000002Z"
    decide("window", start=first, end=end)
    snapshot = history.load_snapshot(pair)
    snapshot["scan"]["mode"] = "passive"
    row = dict(kind="observed", value="2", first_seen=first, last_seen=first)
    snapshot["hosts"][0].update(first_seen=START, last_seen=END, identity_evidence={"firmware": [row]})

    def status():
        diff, _ = reviews.compare("approved:line1", snapshot)
        return diff["reviewed_drift"]["events"][0]["maintenance"]

    assert status() == "inside"
    row["last_seen"] = end
    assert status() == "overlap"
    row["first_seen"] = end
    assert status() == "outside"
    row["last_seen"] = None
    assert status() == "unknown"
