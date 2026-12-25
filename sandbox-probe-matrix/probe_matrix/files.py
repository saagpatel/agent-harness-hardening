"""Put a new file in its place: whole, and never over anything that is there.

An empty file, a link, a folder, a pipe or a device takes a place as well as any other file. The text is written inside a private
folder beside the place, and the finished file then gets its name as a hard link, which the system refuses if something has
appeared there meanwhile. A disk without hard links cannot be used, and `check_free` finds that out before any work is done.
"""

from __future__ import annotations

import os
import secrets
import sys
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path

NOWHERE = "/dev/null"  # exactly this name may stand for "no file": nothing is written


@contextmanager
def _beside(path: str) -> Iterator[tuple[int, int]]:
    """Open the folder of a place once, make a private one in it, and give both. Only the private one is cleaned up."""
    if os.path.basename(path) in ("", ".", ".."):
        raise IsADirectoryError(21, "Is a directory")
    outer = os.open(os.path.dirname(path) or ".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        name = f".spm-part-{secrets.token_hex(8)}"
        os.mkdir(name, 0o700, dir_fd=outer)
        inner = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=outer)
        try:
            made = os.fstat(inner)
            if made.st_uid != os.geteuid() or made.st_mode & 0o077:  # someone put another folder there at once
                raise PermissionError(1, "Operation not permitted")
            try:
                yield outer, inner
            finally:
                for left in os.listdir(inner):
                    os.unlink(left, dir_fd=inner)
                with suppress(OSError):
                    if os.path.samestat(os.stat(name, dir_fd=outer, follow_symlinks=False), made):
                        os.rmdir(name, dir_fd=outer)
        finally:
            os.close(inner)
    finally:
        os.close(outer)


def _write(folder: int, name: str, text: str, mode: int) -> None:
    with os.fdopen(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, mode, dir_fd=folder), "wb") as part:
        part.write(text.encode())
        part.flush()
        os.fsync(part.fileno())


def check_free(path: str) -> None:
    """FileExistsError if the place is taken, another OSError if a file could not be put there. Leaves nothing behind."""
    if path == NOWHERE:
        return
    if os.path.lexists(path):
        raise FileExistsError(17, "File exists")
    with _beside(path) as (_, inner):
        _write(inner, "a", "", 0o600)
        os.link("a", "b", src_dir_fd=inner, dst_dir_fd=inner, follow_symlinks=False)


def same_place(one: str, other: str) -> bool:
    """Would two new files get the same name? The disk itself is asked, because many take NEW and new for one name."""
    if NOWHERE in (one, other) or not os.path.samefile(os.path.dirname(one) or ".", os.path.dirname(other) or "."):
        return False
    with _beside(one) as (_, inner):
        _write(inner, os.path.basename(one), "", 0o600)
        with suppress(FileNotFoundError):
            os.stat(os.path.basename(other), dir_fd=inner)
            return True
    return False


def write_new(path: str | Path, text: str, mode: int = 0o666) -> None:
    """The whole file or none: FileExistsError if anything is there. The umask applies to the mode."""
    path = os.fspath(path)
    if path == NOWHERE:
        return
    with _beside(path) as (outer, inner):
        _write(inner, "part", text, mode)
        os.link("part", os.path.basename(path), src_dir_fd=inner, dst_dir_fd=outer, follow_symlinks=False)


def say(text: str) -> None:
    """Print now, so that a failure is an OSError here. Python would try the rest again at its end and complain a second time."""
    if sys.stdout is None:
        raise OSError(9, "Bad file descriptor")
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except OSError:
        with suppress(OSError, ValueError):
            nowhere = os.open(os.devnull, os.O_WRONLY)
            os.dup2(nowhere, sys.stdout.fileno())
            os.close(nowhere)
        raise
