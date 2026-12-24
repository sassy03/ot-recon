"""Exercise the real launcher and Werkzeug lifecycle without network traffic or sleeps."""
import errno
import socket
from unittest.mock import Mock, call

import pytest

pytest.importorskip("flask")
from ot_recon.webapp import server


@pytest.fixture
def launch(monkeypatch):
    events = Mock()
    sock = events.socket
    sock.getsockname.return_value = (server.HOST, 8765)
    monkeypatch.setattr(socket, "socket", lambda *a, **kw: sock)
    monkeypatch.setattr(socket, "getfqdn", lambda host: host)
    monkeypatch.setattr(server, "create_app", events.create_app)
    monkeypatch.setattr(server.secrets, "token_urlsafe", lambda size: "test-token")
    monkeypatch.setattr(server.webbrowser, "open", events.browser)
    monkeypatch.setattr(server.LocalServer, "serve_forever", events.serve)
    monkeypatch.setattr(server.threading, "Thread",
                        lambda target, args, daemon: Mock(start=lambda: target(*args)))
    return events


def test_default_binds_before_browser_and_closes(launch, capsys):
    server.main([])
    launch.create_app.assert_called_once_with("test-token")
    launch.socket.bind.assert_called_once_with(("127.0.0.1", 8765))
    launch.browser.assert_called_once_with("http://127.0.0.1:8765/?token=test-token")
    names = [c[0] for c in launch.mock_calls]
    assert names.index("socket.listen") < names.index("browser") < names.index("serve")
    launch.socket.close.assert_called_once()
    assert "separate session" not in capsys.readouterr().out


@pytest.mark.parametrize("winerror", [None, 10013, 10048])
def test_busy_default_uses_actual_port(launch, capsys, winerror):
    error = OSError(errno.EADDRINUSE if not winerror else errno.EACCES, "busy")
    if winerror:
        error.winerror = winerror
    launch.socket.bind.side_effect = [error, None]
    launch.socket.getsockname.return_value = (server.HOST, 50239)
    server.main([])
    assert launch.socket.bind.call_args_list == [call((server.HOST, 8765)), call((server.HOST, 0))]
    url = "http://127.0.0.1:50239/?token=test-token"
    launch.browser.assert_called_once_with(url)
    output = capsys.readouterr().out
    assert url in output and "separate session" in output and ":8765/?" not in output


@pytest.mark.parametrize("args,code", [(["--port", "8765"], errno.EADDRINUSE), ([], errno.EADDRNOTAVAIL)])
def test_failed_bind_never_publishes_token(launch, args, code, capsys):
    launch.socket.bind.side_effect = OSError(code, "unavailable")
    with pytest.raises(SystemExit) as exc:
        server.main(args)
    assert exc.value.code == 1
    launch.socket.bind.assert_called_once()
    launch.browser.assert_not_called()
    launch.serve.assert_not_called()
    assert "test-token" not in capsys.readouterr().out


@pytest.mark.parametrize("requested,actual", [(0, 50111), (8787, 8787)])
def test_no_browser(launch, requested, actual, capsys):
    launch.socket.getsockname.return_value = (server.HOST, actual)
    server.main(["--port", str(requested), "--no-browser"])
    launch.socket.bind.assert_called_once_with((server.HOST, requested))
    launch.browser.assert_not_called()
    launch.serve.assert_called_once()
    assert f":{actual}/?token=test-token" in capsys.readouterr().out


def test_listen_failure_never_opens_browser(launch, capsys):
    launch.socket.listen.side_effect = OSError(errno.EADDRINUSE, "busy")
    with pytest.raises(SystemExit):
        server.main([])
    launch.browser.assert_not_called()
    assert "test-token" not in capsys.readouterr().out


def test_browser_failure_keeps_server_running(launch, capsys):
    launch.browser.side_effect = OSError("no browser")
    server.main([])
    launch.serve.assert_called_once()
    assert "manually" in capsys.readouterr().err


@pytest.mark.parametrize("port", ["-1", "65536"])
def test_invalid_port_rejected_before_startup(launch, port):
    with pytest.raises(SystemExit) as exc:
        server.main(["--port", port])
    assert exc.value.code == 2
    launch.create_app.assert_not_called()
