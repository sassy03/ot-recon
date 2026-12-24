"""Cross-entry-point contracts. No submitted jobs or network probes."""
import json
from pathlib import Path
import shutil
import subprocess

import pytest

from ot_recon import __version__
from ot_recon.core import engine
from ot_recon.main import build_parser
from ot_recon.webapp import commands


def test_shipped_browser_contract_matches_cli():
    assert commands.SCRIPT.read_text(encoding="utf-8") == commands.script(), (
        "Regenerate browser metadata with python -m ot_recon.webapp.commands")
    for name in commands.COMMANDS:
        assert callable(getattr(engine, name + "_job"))


def test_unclassified_option_rejected():
    parser = commands.parsers(build_parser())["history"]
    parser.add_argument("--unreviewed")
    with pytest.raises(ValueError, match="unreviewed"):
        commands.actions(parser, "history")


def test_metadata_authentication_and_error_isolation(capsys):
    pytest.importorskip("flask")
    from ot_recon.webapp.api import create_app, parse_command_args

    client = create_app("test").test_client()
    assert client.get("/api/commands").status_code == 401
    payload = client.get("/api/commands", headers={"X-OT-Token": "test"}).json
    assert payload["commands"] == commands.manifest()
    assert payload["version"] == __version__
    assert payload["packages"]["flask"]
    for name, args in [("poc", ["list"]), ("history", ["--help"]), ("drift", ["--fail-on", "x"])]:
        with pytest.raises(ValueError):
            parse_command_args(name, args)
    assert capsys.readouterr() == ("", "")


@pytest.mark.skipif(not shutil.which("node"), reason="Node.js required for browser argument replay")
def test_browser_arguments_parse_like_cli():
    pytest.importorskip("flask")
    from ot_recon.webapp.api import parse_command_args

    cases = json.loads(subprocess.check_output(
        [shutil.which("node"), str(Path(__file__).with_name("web_parity.cjs"))], timeout=30))
    parser = build_parser()
    assert {c["command"] for c in cases} == set(commands.COMMANDS)
    for case in cases:
        command, args = case["command"], case["args"]
        assert vars(parse_command_args(command, args)) == vars(parser.parse_args([command, *args]))


@pytest.mark.skipif(not shutil.which("node"), reason="Node.js required for offline Web UI checks")
@pytest.mark.parametrize("script", ["web_form.cjs", "web_dashboard.cjs"])
def test_browser_workflows(script):
    subprocess.run([shutil.which("node"), str(Path(__file__).with_name(script))], check=True, timeout=30)
