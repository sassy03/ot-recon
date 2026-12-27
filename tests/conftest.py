import getpass
import os
import sys
import tempfile
from pathlib import Path

# pytest creates its base and per-test temp directories with mode 0o700. Under
# Windows ACL configurations that map POSIX modes strictly (restricted tokens,
# container or sandboxed shells), the resulting directory excludes the very
# process that created it and every tmp_path fixture dies with
# PermissionError: [WinError 5]. Widen the mode for directories the test run
# creates; POSIX keeps pytest's restrictive default.
if sys.platform == "win32":
    _os_makedirs, _os_mkdir = os.makedirs, os.mkdir

    def _permissive_makedirs(name, mode=0o777, exist_ok=False):
        return _os_makedirs(name, mode=0o777, exist_ok=exist_ok)

    def _permissive_mkdir(path, mode=0o777, *args, **kwargs):
        return _os_mkdir(path, 0o777, *args, **kwargs)

    os.makedirs, os.mkdir = _permissive_makedirs, _permissive_mkdir

# Ensure the project root is importable as `ot_recon` regardless of where
# pytest is invoked from.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


def _can_enter(path):
    try:
        with os.scandir(path) as entries:
            next(entries, None)
        return True
    except OSError:
        return False


# A pytest temp root left behind by an earlier run under a different token is
# both permanent (mode 0o700, owner not this user) and fatal: pytest reuses it
# by name, cannot enter it, and every tmp_path fixture errors with WinError 5.
# Fall back to a project-local root when the default one is unusable, so a
# damaged %TEMP% cannot block the suite.
_TEMP_ROOT = Path(os.environ.get("PYTEST_DEBUG_TEMPROOT") or tempfile.gettempdir())
_STALE_ROOT = _TEMP_ROOT / f"pytest-of-{getpass.getuser()}"
if _STALE_ROOT.exists() and not _can_enter(_STALE_ROOT):
    _FALLBACK_ROOT = _TEMP_ROOT / "ot-recon-pytest"
    _FALLBACK_ROOT.mkdir(parents=True, exist_ok=True)
    os.environ["PYTEST_DEBUG_TEMPROOT"] = str(_FALLBACK_ROOT)


def pytest_configure(config):
    """Fall back when --basetemp points at a directory this process cannot use.

    pytest reuses a given base temp directory, so one left behind by an earlier
    run under a different token fails the whole session instead of one test.
    """
    given = config.option.basetemp
    if not given:
        return
    path = Path(given)
    if not path.is_absolute():
        path = config.rootpath / path
    if path.exists() and not _can_enter(path):
        config.option.basetemp = None
        print(f"warning: ignoring unusable --basetemp {path}", file=sys.stderr)


import pytest


@pytest.fixture(autouse=True)
def _isolate_output_paths(tmp_path, monkeypatch):
    """Redirect every on-disk location the tool reads or writes into a
    per-test temp dir.

    A scan DELETES the previous run's nmap XML (scanner.clear_artifacts),
    writes audit logs, history snapshots and the CVE cache. Without this,
    any test that reaches those code paths would wipe or pollute the real
    project's output/ directory. Tests that need specific paths still
    monkeypatch their own - theirs are applied after this and win."""

    out = tmp_path / "_output"
    out.mkdir()

    targets = {
        "ot_recon.core.scanner": {
            "DISCOVERY_XML": out / "discovery.xml",
            "SCAN_XML": out / "scan.xml",
            "UDP_SCAN_XML": out / "scan_udp.xml",
        },
        "ot_recon.core.parser": {
            "SCAN_XML": out / "scan.xml",
            "UDP_SCAN_XML": out / "scan_udp.xml",
        },
        "ot_recon.core.assets": {"DATABASE": out / "assets.sqlite3"},
        "ot_recon.core.dispositions": {"DATABASE": out / "dispositions.sqlite3"},
        "ot_recon.core.reviews": {"DATABASE": out / "reviews.sqlite3"},
        "ot_recon.core.demo": {"OUTPUT_DIR": out},
        "ot_recon.core.history": {"HISTORY_DIR": out / "history"},
        "ot_recon.core.cve_cache": {"CVE_CACHE_JSON": out / "cve_cache.json"},
        "ot_recon.main": {"OUTPUT_DIR": out, "AUDIT_DIR": out / "audit"},
        "ot_recon.core.engine": {"OUTPUT_DIR": out, "AUDIT_DIR": out / "audit"},
    }

    import importlib
    for module_name, attrs in targets.items():
        try:
            module = importlib.import_module(module_name)
        except ImportError:
            continue
        for attr, value in attrs.items():
            monkeypatch.setattr(module, attr, value, raising=False)

    # Never leave auditing switched on between tests.
    from ot_recon.core import runner
    runner.reset()
    yield
    runner.reset()
