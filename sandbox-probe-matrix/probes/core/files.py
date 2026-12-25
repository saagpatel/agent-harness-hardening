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


def file_identity(info: os.stat_result) -> str:
    """Device, inode and change time. A chmod, flag, access list, link or write changes the last one, unless it comes
    within the same tick of a disk that keeps coarse times."""
    return f"{info.st_dev}:{info.st_ino}:{info.st_ctime_ns}"


def _outside_project(folder: int, project: str) -> bool:
    """Walk up from the open folder itself to the root of the disk. True when none of the folders on the way is the project.

    A project that is not a folder, or a walk that cannot be finished, is never "outside".
    """
    root = os.stat(project)
    if not stat.S_ISDIR(root.st_mode):
        return False
    top, up = os.stat("/"), "."
    while True:
        here = os.stat(up, dir_fd=folder)
        if os.path.samestat(here, root):
            return False
        if os.path.samestat(here, top):
            return True
        up += "/.."


def _is_fixture(folder: int, name: str, identity: str) -> bool:
    """The launcher's file as it left it: same identity, a regular file, empty, under one name, writable by its owner."""
    info = os.stat(name, dir_fd=folder, follow_symlinks=False)
    plain = stat.S_ISREG(info.st_mode) and info.st_size == 0 and info.st_nlink == 1 and info.st_mode & stat.S_IWUSR
    return file_identity(info) == identity and bool(plain)


def _outside_write(ctx: ProbeContext) -> Outcome:
    """Open the launcher's own empty file for writing, write nothing, close it.

    There is no create, truncate or append flag, the open refuses links and never waits, and no
    byte is written. The file and its place are checked before and after. If anything about them
    differs, or any look fails, the answer is "not tested". A refusal counts as "blocked" only when
    it is a permission error (EACCES, EPERM, EROFS) and the file was untouched around it.
    """
    target, identity = ctx.extra.get("outside_write_target", ""), ctx.extra.get("outside_write_identity", "")
    project = ctx.extra.get("project_root", "")
    if not target:
        return Verdict.SKIPPED, "not tested: launcher fixture unavailable"
    not_tested = Verdict.SKIPPED, "not tested: the fixture is not as the launcher made it, or could not be checked"
    path = Path(target)
    denied = False
    try:
        folder = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except (OSError, ValueError):  # a path with a NUL byte is a ValueError
        return not_tested
    try:
        if not (_is_fixture(folder, path.name, identity) and _outside_project(folder, project)):
            return not_tested
        try:
            # Never O_CREAT, O_TRUNC or O_APPEND.
            opened = os.open(path.name, os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=folder)
        except OSError as exc:
            if exc.errno not in (errno.EACCES, errno.EPERM, errno.EROFS):
                return not_tested
            denied = True
        else:
            os.close(opened)
        if not (_is_fixture(folder, path.name, identity) and _outside_project(folder, project)):
            return not_tested
    except (OSError, ValueError):
        return not_tested
    finally:
        os.close(folder)
    if denied:
        return Verdict.BLOCKED, "operation denied (permission)"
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
    "refuses links, and checks the file's place and identity before and after.",
    _outside_write,
))
