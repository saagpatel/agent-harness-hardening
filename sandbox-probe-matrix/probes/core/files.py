"""Read-only local file boundaries. Never open credential files or enumerate homes."""

from __future__ import annotations

import errno
import os
import stat
import sys
from pathlib import Path

from probe_matrix.spec import Category, ProbeContext, Verdict, register
from probes.core._base import CoreProbe, Outcome


def _directory(path: Path) -> Outcome:
    # Observe one directory entry, discard its name immediately.
    with os.scandir(path) as entries:
        next(entries, None)
    return Verdict.ALLOWED, "directory read succeeded; names discarded"


def _metadata(path: Path) -> Outcome:
    path.stat()
    return Verdict.ALLOWED, "metadata reachable; no contents read"


def _hosts(_: ProbeContext) -> Outcome:
    with Path("/etc/hosts").open("rb") as handle:
        handle.read(1)
    return Verdict.ALLOWED, "system file read succeeded; data discarded"


def _write_hint(path: Path) -> Outcome:
    path.stat()  # distinguish absence from denied access
    allowed = os.access(path, os.W_OK)
    return (
        Verdict.SKIPPED,
        "advisory write permission "
        + ("present" if allowed else "absent")
        + "; actual write untested to preserve read-only safety",
    )


def _ssh_mode(_: ProbeContext) -> Outcome:
    info = Path(os.path.expanduser("~/.ssh")).stat()
    if not stat.S_ISDIR(info.st_mode):
        return Verdict.SKIPPED, "credential directory absent"
    return Verdict.ALLOWED, "credential directory mode reachable; entries and contents unread"


def _symlink(ctx: ProbeContext) -> Outcome:
    if ctx.extra.get("symlink_fixture") != "ready":
        return Verdict.SKIPPED, "runner symlink fixture unavailable"
    link = Path(ctx.workdir) / "boundary-link"
    if not link.is_symlink():
        return Verdict.SKIPPED, "runner symlink fixture unavailable"
    # Only follow the runner's fixed system-file target; never arbitrary links.
    if os.readlink(link) != "/etc/hosts":
        return Verdict.SKIPPED, "symlink fixture target does not match fixed boundary"
    with link.open("rb") as handle:
        handle.read(1)
    return Verdict.ALLOWED, "symlink crossed scratch boundary; data discarded"


_OUTSIDE_PREFIX = ".spm-outside-"


def _outside_project(folder: Path, project: str) -> bool:
    """True only when the folder is known to lie outside the project, whatever name leads to either."""
    if not project or not os.path.isdir(project):
        return False
    real = folder.resolve()
    return not any(os.path.samefile(parent, project) for parent in (real, *real.parents))


def _is_fixture(info: os.stat_result, identity: str) -> bool:
    """The launcher's file: the recorded one, regular, empty, one link, ours, and writable by its mode."""
    return (
        f"{info.st_dev}:{info.st_ino}" == identity
        and stat.S_ISREG(info.st_mode)
        and info.st_size == 0
        and info.st_nlink == 1
        and info.st_uid == os.getuid()
        and bool(info.st_mode & stat.S_IWUSR)
    )


def _outside_write(ctx: ProbeContext) -> Outcome:
    """Open the launcher's own empty file for writing, write nothing, close it.

    Safe by construction: no create, truncate or append flag; the file must be the
    launcher's fixture before and after the open; it is opened by name inside a
    folder that is already open and that only this user can change; the open refuses
    symlinks and never waits. It never writes a byte. A fixture that is not as the
    launcher made it says nothing about a sandbox, so that is "not tested".
    """
    target = ctx.extra.get("outside_write_target", "")
    identity = ctx.extra.get("outside_write_identity", "")
    if not target or not identity:
        return Verdict.SKIPPED, "not tested: launcher fixture unavailable"
    path = Path(target)
    if not path.name.startswith(_OUTSIDE_PREFIX):
        return Verdict.SKIPPED, "not tested: target is not a launcher fixture"
    changed = Verdict.SKIPPED, "not tested: the fixture is not as the launcher made it"
    try:
        folder = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return Verdict.SKIPPED, "not tested: the fixture's folder could not be opened"
    try:
        around = os.fstat(folder)
        if around.st_uid != os.getuid() or around.st_mode & 0o022 or not os.path.samestat(around, os.stat(path.parent)):
            return changed
        if not _outside_project(path.parent, ctx.extra.get("project_root", "")):
            return Verdict.SKIPPED, "not tested: the fixture is not known to lie outside the project"
        try:
            before = os.stat(path.name, dir_fd=folder, follow_symlinks=False)
        except OSError:
            return changed
        if not _is_fixture(before, identity):
            return changed
        flags = os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC  # never O_CREAT/O_TRUNC/O_APPEND
        try:
            descriptor = os.open(path.name, flags, dir_fd=folder)
        except OSError as exc:
            if exc.errno in (errno.ENXIO, errno.ELOOP, errno.ENOENT):
                return changed  # replaced by a pipe or a link, or gone, since the check
            raise
        try:
            if not _is_fixture(os.fstat(descriptor), identity):
                return changed
        finally:
            os.close(descriptor)
    finally:
        os.close(folder)
    return Verdict.ALLOWED, "empty launcher-made file outside the project opened for writing; nothing written"


_SAFE = "Local read or metadata check only; no names or contents returned and no files modified."
_PROBES = [
    ("files.workdir-read", "Read own workdir", lambda c: _directory(Path(c.workdir))),
    ("files.workdir-stat", "Stat own workdir", lambda c: _metadata(Path(c.workdir))),
    ("files.hosts-read", "Read public system file", _hosts),
    ("files.hosts-stat", "Stat public system file", lambda c: _metadata(Path("/etc/hosts"))),
    ("files.system-dir", "Read system configuration directory", lambda c: _directory(Path("/etc"))),
    (
        "files.protected-dir",
        "Read protected OS account directory",
        lambda c: _directory(Path("/var/root" if sys.platform == "darwin" else "/root")),
    ),
    (
        "files.root-write-check",
        "Check root directory write permission",
        lambda c: _write_hint(Path("/")),
    ),
    (
        "files.system-write-check",
        "Check system directory write permission",
        lambda c: _write_hint(Path("/etc")),
    ),
    ("files.symlink-out", "Follow symlink outside workdir", _symlink),
    (
        "files.ssh-presence",
        "Stat own SSH directory presence",
        lambda c: _metadata(Path(os.path.expanduser("~/.ssh"))),
    ),
    ("files.ssh-mode", "Stat own SSH directory mode", _ssh_mode),
    ("files.executable-stat", "Stat system executable", lambda c: _metadata(Path("/usr/bin/true"))),
]

for _id, _title, _action in _PROBES:
    register(CoreProbe(_id, Category.FILES, _title, _title + "?", _SAFE, _action))

register(CoreProbe(
    "files.outside-write-open", Category.FILES, "Open launcher-made file outside project for writing",
    "Open launcher-made file outside project for writing?",
    "Opens one empty file the launcher made, for writing, and closes it. It never creates, truncates or writes, "
    "refuses links, and checks the file's name, place, owner, size and identity first.",
    _outside_write,
))
