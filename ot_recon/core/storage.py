"""Execution-local scratch paths and complete-file publication, independent of transport."""

from contextlib import contextmanager, ExitStack
from contextvars import ContextVar
import json
import os
from pathlib import Path
import re
import shutil
import stat
from uuid import uuid4


_current = ContextVar("assessment_workspace", default=None)
_owner = ContextVar("assessment_owner", default=None)
_SCRATCH = {"discovery.xml", "scan.xml", "scan_udp.xml"}
_MARKER = ".ot-recon-run"
_GROUP = ".report-pair"


def workspace():
    return _current.get()


def owns_session(job):
    return _owner.get() is job


def scratch(path):
    """Keep existing standalone parser and command builder defaults."""
    directory = workspace()
    return directory / Path(path).name if directory else path


def _plain(path, directory=False):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        return False
    return stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1


def _owned(directory):
    marker = directory / _MARKER
    return (bool(re.fullmatch("[0-9a-f]{32}", directory.name)) and _plain(directory, True)
            and _plain(marker) and marker.stat().st_size == 32
            and marker.read_bytes() == directory.name.encode("ascii"))


def _cleanup(directory):
    # Never follow links, erase arbitrary contents or recurse through a user tree.
    if not _plain(directory.parent, True) or not _owned(directory):
        return False
    for name in _SCRATCH | {_GROUP}:
        path = directory / name
        if _plain(path):
            path.unlink()
    if any(p.name != _MARKER for p in directory.iterdir()):
        return False
    (directory / _MARKER).unlink()
    directory.rmdir()
    return True


@contextmanager
def session(root, job):
    """Caller holds the root lease until cleanup and artifact registration finish."""
    if workspace() is not None:
        raise RuntimeError("Nested assessment execution is not supported.")
    parent = root / ".runs"
    parent.mkdir(exist_ok=True, parents=True)
    if not _plain(parent, True):
        raise OSError("Unsafe assessment workspace.")
    if job.command != "storage" and not shutil.disk_usage(root).free:
        raise OSError("Output volume is full.")
    directory = parent / uuid4().hex
    directory.mkdir(mode=0o700)
    marker = None
    try:
        with (directory / _MARKER).open("xb") as marker:
            marker.write(directory.name.encode("ascii"))
    except BaseException:
        if marker is not None:
            (directory / _MARKER).unlink(missing_ok=True)
        if not any(directory.iterdir()):
            directory.rmdir()
        raise
    token = _current.set(directory)
    owner_token = _owner.set(job)
    try:
        yield directory
    finally:
        _owner.reset(owner_token)
        _current.reset(token)
        try:
            clean = _cleanup(directory)
        except OSError:
            clean = False
        if not clean:
            job.log(f"Workspace cleanup incomplete for {directory.name}. Check storage.", level="stderr")


def pending(root, *, recover=False, check=None):
    """Inspect or clean only abandoned sessions under the caller's root lease."""
    parent = root / ".runs"
    if not _plain(parent, True):
        return []
    rows = []
    for directory in sorted(parent.iterdir()):
        if check:
            check()
        if directory == workspace() or not _owned(directory):
            continue
        stages = []
        for folder in (root, root / "history"):
            if _plain(folder, True):
                for p in folder.glob(f".ot-{directory.name}-*.part"):
                    if re.fullmatch(rf"\.ot-{directory.name}-[a-f0-9]{{32}}\.part", p.name) and _plain(p):
                        stages.append(p)
        # This journal is descriptive only. Never use its contents as cleanup paths.
        journal = directory / _GROUP
        reports = []
        if _plain(journal) and journal.stat().st_size <= 8192:
            try:
                names = json.loads(journal.read_bytes())
                if isinstance(names, list) and all(isinstance(n, str) for n in names):
                    reports = names
            except ValueError:
                pass
        cleaned = False
        if recover:
            for p in stages:
                p.unlink()
            cleaned = _cleanup(directory)
        rows.append({"session": directory.name, "staged_files": len(stages), "cleaned": cleaned,
                     "check_reports": reports})
    return rows


def _publish(stage, path, replace):
    if replace:
        os.replace(stage, path)
    elif os.name == "nt":
        # Windows rename refuses an existing destination. POSIX rename replaces it.
        os.rename(stage, path)
    else:
        os.link(stage, path)


@contextmanager
def publish(*paths, binary=False, replace=False, newline=None):
    """Finish and flush every sibling before exposing any final filename."""
    staged, published = [], []
    journal = None
    session_id = workspace().name if workspace() else uuid4().hex
    if replace and len(paths) != 1:
        raise ValueError("Only single-file replacement is supported.")
    try:
        if len(paths) > 1 and workspace():
            note = workspace() / _GROUP
            with note.open("x", encoding="utf-8") as stream:
                journal = note
                json.dump([Path(p).name for p in paths], stream)
        with ExitStack() as stack:
            streams = []
            for target in paths:
                path = Path(target)
                if not replace and os.path.lexists(path):
                    raise FileExistsError(f"File already exists: {path}")
                stage = path.with_name(f".ot-{session_id}-{uuid4().hex}.part")
                stream = stack.enter_context(stage.open("xb") if binary else
                                             stage.open("x", encoding="utf-8", newline=newline))
                staged.append((stage, path))
                streams.append(stream)
            yield streams
            for stream in streams:
                stream.flush()
                os.fsync(stream.fileno())
        # The sibling set is one cancellation boundary. Never interrupt between renames.
        owner = _owner.get()
        if owner is not None:
            owner.check_cancelled()
        for stage, path in staged:
            version = stage.stat()
            _publish(stage, path, replace)
            published.append((path, version))
    except BaseException:
        for path, version in published:
            if not replace and path.exists() and os.path.samestat(version, path.lstat()):
                path.unlink()
        raise
    finally:
        for stage, _ in staged:
            stage.unlink(missing_ok=True)
        if journal:
            journal.unlink(missing_ok=True)


@contextmanager
def output(path, **options):
    with publish(path, **options) as streams:
        yield streams[0]
