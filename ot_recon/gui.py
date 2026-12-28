# ot_recon/gui.py
#
# Optional GUI front-end for ot-recon, built with Gooey. Kept as a
# separate entry point from main.py so the plain CLI (`ot-recon ...`)
# never requires wxPython/Gooey as a dependency - only people who want
# the GUI (`ot-recon-gui`) need those installed.
#
# Reuses run_scan/run_diff/run_history from main.py directly, so there is
# exactly one implementation of the actual logic; this file only adds a
# GooeyParser-based argument form on top of it.

import argparse
import inspect
import sys

from gooey import Gooey, GooeyParser

from ot_recon.core.profiles import PROFILES
from ot_recon.main import (
    run_scan, run_diff, run_monitor, run_storage, run_history, run_report, run_demo,
    run_passive, run_drift, run_poc_command, run_tags, register_commands, run_review, run_assets, run_evidence,
)


def _no_color_kwargs():
    """Python 3.14+ colorizes argparse help by default (ANSI escapes).
    Gooey copies that colored usage text into its sidebar labels, so they
    render as raw escape codes. Disable color when the interpreter supports
    the option; older versions of argparse have no color support anyway."""

    try:
        params = inspect.signature(argparse.ArgumentParser.__init__).parameters
    except (TypeError, ValueError):
        return {}

    return {"color": False} if "color" in params else {}


class _DesktopParser(GooeyParser):
    """Apply widget hints to the shared options, including nested subparsers."""

    def __init__(self, **kwargs):
        super().__init__(**{**kwargs, **_no_color_kwargs()})

    def add_argument(self, *args, **kwargs):
        if args[0] == "--profile":
            kwargs.update(widget="Dropdown", choices=tuple(PROFILES))
        elif args[0] == "--dir":
            kwargs["widget"] = "DirChooser"
        elif args[0] in {"--out", "--outfile"}:
            kwargs["widget"] = "FileSaver"
        elif args[0] in {"--config", "--snmp-inventory", "--capture", "--bundle", "--mapping", "--pcap", "--latest", "--snapshot", "--to",
                         "--module", "--context", "--migrate", "--from", "--baseline"}:
            kwargs["widget"] = "FileChooser"
        return super().add_argument(*args, **kwargs)


def make_gui_parser():
    """Build the desktop form without launching wxPython."""
    return register_commands(_DesktopParser(
        prog="ot-recon", description="OT Network Recon Tool (Safe & OT-aware)"))


@Gooey(
    program_name="OT-Recon",
    program_description="OT Network Reconnaissance Tool",
    default_size=(900, 700),
    tabbed_groups=True,
    target=f'"{sys.executable}" -u -m ot_recon.gui',
    # ot-recon's fingerprinter already prints "Fingerprinted N/M (ip)" as
    # each host finishes - Gooey can turn that straight into a real
    # progress bar with no changes to the scanning code itself.
    progress_regex=r"Fingerprinted (\d+)/(\d+)",
    progress_expr="x[0] / x[1] * 100",
    hide_progress_msg=False,
    # NOTE: do NOT set richtext_controls=True. It selects Gooey's
    # RichTextConsole, which calls colored.style.ESC - removed in recent
    # releases of the `colored` package - so the whole GUI crashed at
    # startup (AttributeError). The plain console is all this tool needs.
)
def build_gui_parser():
    return make_gui_parser().parse_args()


def gui_main():
    args = build_gui_parser()

    # run_scan/run_diff/run_history read args.config / args.outfile as
    # plain strings via Path(...); GooeyParser's FileChooser/FileSaver
    # widgets already hand back plain path strings (or None if left
    # blank), so these drop straight in with zero changes to main.py.
    if args.command == "scan":
        run_scan(args)
    elif args.command == "diff":
        run_diff(args)
    elif args.command == "monitor":
        run_monitor(args)
    elif args.command == "storage":
        run_storage(args)
    elif args.command == "history":
        run_history(args)
    elif args.command == "report":
        run_report(args)
    elif args.command == "demo":
        run_demo(args)
    elif args.command == "passive":
        run_passive(args)
    elif args.command == "evidence":
        run_evidence(args)
    elif args.command == "assets":
        run_assets(args)
    elif args.command == "review":
        run_review(args)
    elif args.command == "drift":
        run_drift(args)
    elif args.command == "tags":
        run_tags(args)
    elif args.command == "poc":
        run_poc_command(args)


if __name__ == "__main__":
    gui_main()
