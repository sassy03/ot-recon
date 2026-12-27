# tests/test_gui.py
#
# gui.py deliberately contains zero business logic of its own - it builds
# a GooeyParser form and dispatches to the exact same run_scan/run_diff/
# run_history functions main.py's CLI uses. So these tests don't need
# wxPython/Gooey running at all: they mock build_gui_parser() to return a
# fake Namespace and assert gui_main() calls the right run_* function.
# That's the whole contract gui.py needs to uphold.

from unittest.mock import patch, MagicMock
import argparse

import pytest

pytest.importorskip("gooey", reason="GUI tests require the optional 'gui' extra")

from ot_recon import gui


def _args(command, **kwargs):
    return argparse.Namespace(command=command, **kwargs)


def test_gui_main_dispatches_scan():
    fake_args = _args("scan", target="10.0.0.0/24")

    with patch.object(gui, "build_gui_parser", return_value=fake_args), \
         patch.object(gui, "run_scan") as mock_run_scan, \
         patch.object(gui, "run_diff") as mock_run_diff, \
         patch.object(gui, "run_history") as mock_run_history:
        gui.gui_main()

    mock_run_scan.assert_called_once_with(fake_args)
    mock_run_diff.assert_not_called()
    mock_run_history.assert_not_called()


def test_gui_main_dispatches_diff():
    fake_args = _args("diff", from_snapshot=None, to_snapshot=None)

    with patch.object(gui, "build_gui_parser", return_value=fake_args), \
         patch.object(gui, "run_scan") as mock_run_scan, \
         patch.object(gui, "run_diff") as mock_run_diff, \
         patch.object(gui, "run_history") as mock_run_history:
        gui.gui_main()

    mock_run_diff.assert_called_once_with(fake_args)
    mock_run_scan.assert_not_called()
    mock_run_history.assert_not_called()


def test_gui_main_dispatches_history():
    fake_args = _args("history", limit=20)

    with patch.object(gui, "build_gui_parser", return_value=fake_args), \
         patch.object(gui, "run_scan") as mock_run_scan, \
         patch.object(gui, "run_diff") as mock_run_diff, \
         patch.object(gui, "run_history") as mock_run_history:
        gui.gui_main()

    mock_run_history.assert_called_once_with(fake_args)
    mock_run_scan.assert_not_called()
    mock_run_diff.assert_not_called()


def test_gui_main_dispatches_report():
    fake_args = _args("report", snapshot=None, out=None, no_diff=False)

    with patch.object(gui, "build_gui_parser", return_value=fake_args), \
         patch.object(gui, "run_scan") as mock_run_scan, \
         patch.object(gui, "run_report") as mock_run_report:
        gui.gui_main()

    mock_run_report.assert_called_once_with(fake_args)
    mock_run_scan.assert_not_called()


def test_gui_main_dispatches_demo():
    fake_args = _args("demo", out=None)

    with patch.object(gui, "build_gui_parser", return_value=fake_args), \
         patch.object(gui, "run_scan") as mock_run_scan, \
         patch.object(gui, "run_demo") as mock_run_demo:
        gui.gui_main()

    mock_run_demo.assert_called_once_with(fake_args)
    mock_run_scan.assert_not_called()


def test_gui_main_dispatches_passive():
    fake_args = _args("passive", pcap="cap.pcap")

    with patch.object(gui, "build_gui_parser", return_value=fake_args), \
         patch.object(gui, "run_scan") as mock_run_scan, \
         patch.object(gui, "run_passive") as mock_run_passive:
        gui.gui_main()

    mock_run_passive.assert_called_once_with(fake_args)
    mock_run_scan.assert_not_called()


def test_gui_main_dispatches_drift():
    fake_args = _args("drift", format="text")

    with patch.object(gui, "build_gui_parser", return_value=fake_args), \
         patch.object(gui, "run_scan") as mock_run_scan, \
         patch.object(gui, "run_drift") as mock_run_drift:
        gui.gui_main()

    mock_run_drift.assert_called_once_with(fake_args)
    mock_run_scan.assert_not_called()


def test_gui_main_dispatches_tags():
    fake_args = _args("tags", target="10.0.0.5")

    with patch.object(gui, "build_gui_parser", return_value=fake_args), \
         patch.object(gui, "run_scan") as mock_run_scan, \
         patch.object(gui, "run_tags") as mock_run_tags:
        gui.gui_main()

    mock_run_tags.assert_called_once_with(fake_args)
    mock_run_scan.assert_not_called()


def test_gui_main_dispatches_poc():
    fake_args = _args("poc", poc_command="list")

    with patch.object(gui, "build_gui_parser", return_value=fake_args), \
         patch.object(gui, "run_scan") as mock_run_scan, \
         patch.object(gui, "run_poc_command") as mock_run_poc:
        gui.gui_main()

    mock_run_poc.assert_called_once_with(fake_args)
    mock_run_scan.assert_not_called()


def test_gui_main_no_command_calls_nothing():
    """Gooey always shows the subcommand picker, but guard the case where
    no action matches anyway rather than silently assuming one."""

    fake_args = _args(None)

    with patch.object(gui, "build_gui_parser", return_value=fake_args), \
         patch.object(gui, "run_scan") as mock_run_scan, \
         patch.object(gui, "run_diff") as mock_run_diff, \
         patch.object(gui, "run_history") as mock_run_history:
        gui.gui_main()

    mock_run_scan.assert_not_called()
    mock_run_diff.assert_not_called()
    mock_run_history.assert_not_called()



# --- parser parity: GUI form must stay in sync with the CLI parser ---
#
# gui.py builds its own GooeyParser (it needs widget= hints), so nothing
# structural stops it drifting from main.build_parser(). That already
# happened once: --cve-live was added to the CLI, the GUI form wasn't
# updated, and every GUI scan then crashed with AttributeError inside
# run_scan - invisible to the dispatch tests above because they mock
# run_scan entirely. These tests compare the real parsers instead.

from ot_recon.main import build_parser


def _parse(parser, argv):
    return vars(parser.parse_args(argv))


@pytest.mark.parametrize("argv", [
    ["scan", "10.0.0.0/24"],
    ["passive", "--pcap", "capture.pcap"],
    ["drift"],
    ["evidence", "verify", "--bundle", "run.zip"],
    ["assets", "timeline", "--id", "ASSET-000001"],
    ["review", "list"],
    ["review", "show", "--name", "line1"],
    ["report", "--baseline", "approved:line1"],
    ["diff"],
    ["history"],
    ["history", "--migrate", "old.json", "--out", "new.json"],
    ["report"],
    ["demo"],
    ["tags", "10.0.0.5"],
    ["tags", "10.0.0.5", "--vendor", "siemens", "--db", "1:0:16"],
    ["poc", "list"],
    ["poc", "scaffold", "--cve", "CVE-2025-11044"],
    ["poc", "assess", "--cve", "CVE-2025-11044", "--host", "host.json"],
    ["poc", "validate", "--module", "mod.py", "--target", "10.0.0.5"],
])
def test_gui_parser_produces_same_args_and_defaults_as_cli_parser(argv):
    cli = _parse(build_parser(), argv)
    gui_ns = _parse(gui.make_gui_parser(), argv)

    assert set(gui_ns) == set(cli), (
        f"GUI and CLI parsers disagree on arguments for {argv[0]!r}: "
        f"only in CLI={sorted(set(cli) - set(gui_ns))}, "
        f"only in GUI={sorted(set(gui_ns) - set(cli))}"
    )
    assert gui_ns == cli  # same defaults too (None -> falls through to config)


def test_gui_scan_namespace_satisfies_everything_run_scan_reads():
    """Direct guard for the original bug: every args.<name> that run_scan
    touches must exist on the namespace the GUI produces."""

    import inspect
    import re
    from ot_recon import main as main_module
    from ot_recon.core import engine

    source = inspect.getsource(main_module.run_scan) + inspect.getsource(engine.scan_job)
    needed = set(re.findall(r"args\.(\w+)", source))
    needed |= set(re.findall(r'getattr\(args, "(\w+)"', source))
    provided = set(_parse(gui.make_gui_parser(), ["scan", "10.0.0.0/24"]))

    assert needed <= provided, f"GUI scan form is missing: {sorted(needed - provided)}"


def test_gui_tags_namespace_satisfies_everything_run_tags_reads():
    import inspect
    import re
    from ot_recon import main as main_module
    from ot_recon.core import engine

    source = inspect.getsource(main_module.run_tags) + inspect.getsource(engine.tags_job)
    needed = set(re.findall(r"args\.(\w+)", source))
    needed |= set(re.findall(r'getattr\(args, "(\w+)"', source))
    provided = set(_parse(gui.make_gui_parser(), ["tags", "10.0.0.5"]))

    assert needed <= provided, f"GUI tags form is missing: {sorted(needed - provided)}"


def test_gui_scan_form_covers_recent_cli_scan_options():
    gui_ns = _parse(gui.make_gui_parser(), ["scan", "10.0.0.0/24"])
    for name in ("deep_inspection", "compare", "fail_on_drift", "webhook",
                 "webhook_timeout", "profile", "scope", "exclude", "force",
                 "dry_run", "include_self", "cve_live", "cve_timeout"):
        assert name in gui_ns, name



def test_gui_parser_disables_argparse_color_for_clean_sidebar_labels():
    """Python 3.14+ colorizes argparse help by default. Gooey copies colored
    usage text into its sidebar labels, so the labels showed raw ANSI codes.
    Every parser in the GUI form must have color disabled and no escapes.
    """

    parser = gui.make_gui_parser()
    if "color" in vars(parser):
        assert parser.color is False

    sub_action = next(
        a for a in parser._actions if hasattr(a, "choices") and isinstance(a.choices, dict)
    )
    for name, sub in sub_action.choices.items():
        assert "\x1b" not in sub.prog, name
        if "color" in vars(sub):
            assert sub.color is False, name


def test_gui_does_not_enable_richtext_console():
    """Regression: richtext_controls=True makes Gooey use RichTextConsole,
    which calls colored.style.ESC - removed in recent `colored` releases -
    so the entire GUI crashed with AttributeError the moment it started.
    That only showed up when gui.py was really launched (the parser/dispatch
    tests never start Gooey), so pin the known-bad option explicitly."""

    import inspect
    source = inspect.getsource(gui)
    code_lines = [l for l in source.splitlines() if not l.strip().startswith("#")]
    assert not any("richtext_controls" in l for l in code_lines)


def test_gui_sets_module_target_for_global_invocation():
    """Gooey defaults to sys.argv[0] as the command target when spawning its
    subprocess. On Windows, entry_point executables (Scripts/ot-recon-gui.exe)
    set sys.argv[0] to an extensionless path that does not exist on disk,
    causing python.exe to fail with [Errno 2] No such file or directory.
    Setting target to run via -m ot_recon.gui ensures it works globally."""
    rg = gui.build_gui_parser.__closure__[1].cell_contents
    gooey_params = [c.cell_contents for c in rg.__closure__ if isinstance(c.cell_contents, dict)][0]
    assert "-m ot_recon.gui" in gooey_params.get("target", "")



def test_scan_profile_is_optional_gooey_dropdown():
    from gooey.python_bindings.argparse_to_json import convert
    from ot_recon.core.profiles import PROFILES

    parser = gui.make_gui_parser()
    spec = convert(parser, num_required_cols=1, num_optional_cols=2)
    groups = spec["widgets"]["ot-recon scan"]["contents"]
    profile, = [item for group in groups for item in group["items"] if item["id"] == "--profile"]
    assert profile["type"] == "Dropdown"
    assert profile["data"]["choices"] == list(PROFILES)
    assert profile["data"]["default"] is None
    for name in PROFILES:
        assert parser.parse_args(["scan", "192.0.2.1", "--profile", name]).profile == name
    assert build_parser().parse_args(["scan", "192.0.2.1", "--profile", "plant"]).profile == "plant"
