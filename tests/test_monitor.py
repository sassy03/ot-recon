"""Local telemetry tests. No network I/O or real sampling delays."""
from contextlib import closing
import json
import socket
import sys
from types import SimpleNamespace

import pytest

from ot_recon import main
from ot_recon.core import engine, jobs, monitor
from ot_recon.core.job_history import JobHistory


@pytest.fixture
def source(monkeypatch):
    state = SimpleNamespace(now=0, row=dict.fromkeys(monitor.FIELDS, 0), reads=0)

    def read(*, pernic, nowrap):
        assert pernic and not nowrap
        state.reads += 1
        return {"LAN 1": SimpleNamespace(**state.row)} if state.row is not None else {}

    def wait(_, delay):
        state.now += delay
        state.row["bytes_recv"] += 100
        return False

    def forbid(*args, **kwargs):
        pytest.fail("Network operation attempted")

    monkeypatch.setitem(sys.modules, "psutil", SimpleNamespace(net_io_counters=read))
    monkeypatch.setattr(monitor, "monotonic", lambda: state.now)
    monkeypatch.setattr(monitor, "Event", lambda: SimpleNamespace(is_set=lambda: False,
                        wait=lambda delay: wait(None, delay), set=lambda: None))
    monkeypatch.setattr(socket, "socket", forbid)
    monkeypatch.setattr(socket, "getaddrinfo", forbid)
    return state


def test_actual_elapsed_reset_and_loss(source):
    session = monitor.Session("LAN 1")
    source.now = 4
    source.row.update(bytes_recv=500, packets_recv=12, bytes_sent=10, dropin=1)
    row = session.sample()
    assert row["rx_bps"] == 1000 and row["tx_bps"] == 20 and row["rx_pps"] == 3
    source.now += 1
    source.row.update(bytes_recv=0)
    assert session.sample()["reset"] and session.snapshot()["resets"] == 1
    source.now += 1
    source.row.update(bytes_recv=25)
    assert session.sample()["rx_bps"] == 200
    assert session.snapshot()["totals"]["bytes_recv"] == 525
    source.row = None
    session.stop.wait = lambda delay: False
    session.run()
    assert session.state == "failed" and "unavailable" in session.error
    assert session.snapshot()["count"] == 3


def test_window_is_bounded_but_totals_are_not(source):
    session = monitor.Session("LAN 1", interval=2, duration=605)
    session.run()
    result = session.snapshot()
    assert result["state"] == "completed" and result["count"] == 303
    assert len(result["samples"]) == monitor.WINDOW
    assert result["samples"][-1]["seconds"] == 1
    assert result["totals"]["bytes_recv"] == 30300


@pytest.mark.parametrize("args", [("", 1, 5), ("LAN 1", True, 5), ("LAN 1", 61, 0),
                                  ("LAN 1", 2, 1), ("LAN 1", 1, -1), ("LAN 1", 1, 86401)])
def test_reject_invalid_options_before_reading(source, args):
    with pytest.raises(monitor.MonitorError):
        monitor.Session(*args)
    assert source.reads == 0


def test_cli_stream(source, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["ot-recon", "monitor"])
    main.main()
    assert json.loads(capsys.readouterr().out) == {"interfaces": ["LAN 1"]}
    sys.argv.extend(["--interface", "LAN 1", "--interval", "1", "--duration", "2"])
    main.main()
    start, first, second, end = map(json.loads, capsys.readouterr().out.splitlines())
    assert start["state"] == "running" and first["rx_bps"] == 800
    assert second["elapsed"] == 2 and end["state"] == "completed"
    assert end["totals"]["bytes_recv"] == 200


def test_missing_extra(monkeypatch):
    monkeypatch.setitem(sys.modules, "psutil", None)
    with pytest.raises(monitor.MonitorError, match="monitor extra"):
        monitor.counters()


def test_monitor_is_independent_of_active_assessment(monkeypatch):
    pytest.importorskip("flask")
    from ot_recon.webapp.api import create_app
    pending = []
    monkeypatch.setattr(monitor, "counters", lambda: {"LAN": dict.fromkeys(monitor.FIELDS, 0)})
    monkeypatch.setattr(monitor, "Thread", lambda **kw: SimpleNamespace(start=lambda: pending.append(kw["target"])))
    client = create_app("secret").test_client()
    url = "/api/monitor"
    auth = {"X-OT-Token": "secret"}
    assert client.get(url).status_code == 401
    assert client.post(url + "/start", json={"interface": "LAN"}).status_code == 401
    assert client.get(url + "/interfaces", headers=auth).json == {"interfaces": ["LAN"]}

    def start(**options):
        return client.post(url + "/start", json={"interface": "LAN", **options}, headers=auth)

    def stop(identifier):
        return client.post(url + "/stop", json={"id": identifier}, headers=auth)

    assert start(target="invalid").status_code == 400
    with closing(JobHistory(engine.OUTPUT_DIR).claim(jobs.Job("history"))):
        first = start(duration=0)
        assert first.status_code == 202 and first.cache_control.no_store
        assert start().status_code == 400
        assert client.get(url, headers=auth).json["state"] == "running"
    assert engine.storage_job(SimpleNamespace(operation="status", backup_id=None),
                              jobs.Job("storage")).data["sessions"] == []
    assert stop(first.json["id"]).status_code == 202
    pending.pop()()
    assert client.get(url, headers=auth).json["state"] == "stopped"
    second = start()
    assert second.status_code == 202
    assert stop(first.json["id"]).status_code == 400
    assert stop(second.json["id"]).status_code == 202
    pending.pop()()
