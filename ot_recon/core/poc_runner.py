# ot_recon/core/poc_runner.py
#
# Child-process entry point for the PoC harness. Kept separate from poc.py
# so a module crash, a hung socket or a sys.exit() cannot take down the
# parent `ot-recon` process.
#
# Usage (internal):
#   python -m ot_recon.core.poc_runner <module.py> <target>
# with the host context passed as JSON on stdin.

import importlib.util
import json
import sys
import traceback

from ot_recon.core.poc import RESULT_PREFIX


def _load_module(path):
    spec = importlib.util.spec_from_file_location("ot_recon_poc_module", path)

    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load module from {path}")

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _emit(payload):
    sys.stdout.write(RESULT_PREFIX + json.dumps(payload, default=str) + "\n")
    sys.stdout.flush()


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)

    if len(argv) != 2:
        _emit({"ok": False, "error": "usage: poc_runner <module.py> <target>"})
        return 2

    module_path, target = argv

    try:
        context = json.loads(sys.stdin.read() or "{}")
        if not isinstance(context, dict):
            context = {"context": context}
    except (ValueError, TypeError) as e:
        _emit({"ok": False, "error": f"invalid JSON context: {e}"})
        return 2

    try:
        module = _load_module(module_path)

        meta = getattr(module, "META", None)
        if not isinstance(meta, dict):
            raise ValueError("module does not define a META dict")

        check = getattr(module, "check", None)
        if not callable(check):
            raise ValueError("module does not define a callable check(target, context)")

        result = check(target, context)

        if result is None:
            result = {
                "applicable": None,
                "evidence": "check() returned None",
            }
        elif not isinstance(result, dict):
            result = {
                "applicable": None,
                "evidence": f"check() returned {type(result).__name__}, expected dict",
            }

        _emit({"ok": True, "result": result})
        return 0
    except BaseException as e:  # noqa: BLE001 - report anything the module does
        _emit({
            "ok": False,
            "error": f"{type(e).__name__}: {e}",
            "traceback": traceback.format_exc(),
        })
        return 1


if __name__ == "__main__":
    sys.exit(main())
