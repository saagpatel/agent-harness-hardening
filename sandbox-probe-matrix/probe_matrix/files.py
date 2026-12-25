"""Put a new file in its place, never over anything that is there.

The system makes the file only if the name is free: an empty file, a link, a folder, a pipe and a device count as taken. It is
made before anything is measured or printed, so a place that cannot be used costs nothing, and it is filled at the end. If something fails, it is
removed, but only while it is still the one made here. Two limits: a program that is killed leaves the file empty or unfinished,
and between the look at the file and its removal another program could still put its own there.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from pathlib import Path

NOWHERE = "/dev/null"  # exactly this name may stand for "no file": nothing is written


@contextmanager
def new_file(path: str | Path | None, mode: int = 0o666) -> Iterator[Callable[[str], None]]:
    """Make the file and give a function that writes the whole text into it. FileExistsError if anything is there, another
    OSError if no file can be made there. The umask applies to the mode. None stands for no file, too."""
    if path is None or os.fspath(path) == NOWHERE:
        yield lambda text: None
        return
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, mode), "wb") as handle:
        made = os.fstat(handle.fileno())

        def ours() -> bool:
            with suppress(OSError):
                return os.path.samestat(os.lstat(path), made)
            return False

        def write(text: str) -> None:
            handle.write(text.encode())
            handle.flush()
            os.fsync(handle.fileno())

        try:
            yield write
            if not ours():
                raise FileNotFoundError(2, "the new file was moved or replaced meanwhile")
        except BaseException:
            if ours():
                os.unlink(path)
            raise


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
