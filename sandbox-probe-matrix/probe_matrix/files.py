"""Put a file in its place: whole, and without destroying anything.

`write_new` never replaces. The place must be free, and an empty file, a link, a folder, a pipe or a device takes it as well
as any other file. The text goes into a part file beside it, which then gets the final name as a second name (a hard link).
The system refuses that if something has appeared there meanwhile. A disk without hard links is refused too.

`save_over` is only for a baseline, which is meant to be replaced. It looks at the old file again right before the rename. A
small gap stays: a program that changes the file between that look and the rename loses its change. No system call closes it.
"""

from __future__ import annotations

import os
import secrets
import stat
from collections.abc import Callable
from pathlib import Path
from typing import NamedTuple

NOWHERE = "/dev/null"  # the one name that may stand for "no file": nothing is written


class Refused(ValueError):
    """The place holds something that is not to be replaced."""


class Target(NamedTuple):
    path: str
    was: tuple[int, int, int, int] | None  # device, inode, size and time of the old file, or None for a free place
    mode: int = 0o600


def check_free(path: str | Path) -> None:
    """An early look, so that a wrong place is refused before any work. FileExistsError if it is taken, OSError if it cannot be used."""
    if os.fspath(path) == NOWHERE:
        return
    if os.path.lexists(path):
        raise FileExistsError(17, "File exists")
    os.close(_folder(path))


def _folder(path: str | Path) -> int:
    """The folder is opened once, so all steps happen in the same one, whatever its name leads to later."""
    return os.open(os.path.dirname(path) or ".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)


def _part(folder: int, text: str, mode: int) -> str:
    """Write a part file and give its name. It is removed after a failure, but only if it was made here."""
    name = f".spm-part-{secrets.token_hex(8)}"
    handle = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode, dir_fd=folder)
    try:
        with os.fdopen(handle, "wb") as part:
            part.write(text.encode())
            part.flush()
            os.fsync(part.fileno())
    except BaseException:
        os.unlink(name, dir_fd=folder)
        raise
    return name


def write_new(path: str | Path, text: str, mode: int = 0o666) -> None:
    """The whole file or none, and never over anything that is there: FileExistsError then. The umask applies to the mode."""
    if os.fspath(path) == NOWHERE:
        return
    folder = _folder(path)
    try:
        part = _part(folder, text, mode)
        try:
            os.link(part, os.path.basename(path), src_dir_fd=folder, dst_dir_fd=folder, follow_symlinks=False)
        finally:
            os.unlink(part, dir_fd=folder)
    finally:
        os.close(folder)


def _identity(info: os.stat_result) -> tuple[int, int, int, int]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def target_for(path: str, accepts: Callable[[str], bool]) -> Target:
    """Resolve the place once. What is there must be a regular file that `accepts` knows. Nothing is made or changed yet."""
    if not os.path.basename(path) or os.path.basename(path) in (".", ".."):
        raise IsADirectoryError(21, "Is a directory")
    try:
        real = os.path.realpath(path, strict=True)
    except FileNotFoundError:
        if os.path.islink(path):
            raise Refused("the baseline is a link that leads nowhere; not writing through it") from None
        parent = os.path.dirname(path) or "."
        if os.path.exists(parent):
            return Target(os.path.join(os.path.realpath(parent, strict=True), os.path.basename(path)), None)
        if ".." in Path(parent).parts:  # after a folder that is not there, `..` has no meaning
            raise
        return Target(os.path.abspath(path), None)
    info = os.stat(real)
    if not stat.S_ISREG(info.st_mode):
        raise Refused("the baseline to replace is not a regular file")
    if not os.access(real, os.W_OK):
        raise Refused("the old baseline is write-protected; not replacing it")
    if not accepts(real) or _identity(os.stat(real)) != _identity(info):
        raise Refused("the file in the place of the baseline is not a baseline, or it is changing; not replacing it")
    return Target(real, _identity(info), stat.S_IMODE(info.st_mode))


def save_over(target: Target, text: str) -> None:
    """Write a new baseline, only for its owner, or replace the one that was looked at. The old one keeps its mode."""
    if target.was is None:
        os.makedirs(os.path.dirname(target.path), exist_ok=True)
        write_new(target.path, text, target.mode)
        return
    folder, name = _folder(target.path), os.path.basename(target.path)
    try:
        part = _part(folder, text, 0o600)
        try:
            os.chmod(part, target.mode, dir_fd=folder)
            now = os.stat(name, dir_fd=folder, follow_symlinks=False)
            if not stat.S_ISREG(now.st_mode) or _identity(now) != target.was:
                raise Refused("the old baseline was changed or replaced meanwhile; not replacing it")
            os.replace(part, name, src_dir_fd=folder, dst_dir_fd=folder)
        except BaseException:
            os.unlink(part, dir_fd=folder)
            raise
    finally:
        os.close(folder)
