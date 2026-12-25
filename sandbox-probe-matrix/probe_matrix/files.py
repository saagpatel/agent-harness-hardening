"""Put a new file in its place. Nothing that is there is ever replaced, changed or deleted.

The system makes the file only if the name is free: an empty file, a link, a folder, a pipe and a device count as taken. It is
made before anything is measured or printed, so a place that cannot be used costs nothing, and it is filled at the end. If
something fails, the file made here is emptied through its open handle and stays: to delete it by its name could hit a file that
another program has put there meanwhile. A program that is killed can leave it unfinished.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import TextIO

NOWHERE = "/dev/null"  # exactly this name may stand for "no file": nothing is written


@contextmanager
def new_file(path: str | Path | None, mode: int = 0o666) -> Iterator[Callable[[str], None]]:
    """Make the file and give a function that writes the whole text into it. FileExistsError if anything is there, another
    OSError if no file can be made there. The umask applies to the mode. None stands for no file, too."""
    if path is None or os.fspath(path) == NOWHERE:
        yield lambda text: None
        return
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, mode), "wb", buffering=0) as handle:

        def write(text: str) -> None:
            left = memoryview(text.encode())
            while left:
                left = left[handle.write(left):]
            os.fsync(handle.fileno())
            if not os.path.samestat(os.lstat(path), os.fstat(handle.fileno())):
                raise FileNotFoundError(2, "the new file was moved or replaced meanwhile")

        try:
            yield write
        except BaseException:
            with suppress(OSError):
                os.ftruncate(handle.fileno(), 0)
            raise


def say(text: str, stream: TextIO | None) -> None:
    """Print now, so that a failure is an OSError here. Python would try the rest again at its end and complain a second time."""
    if stream is None:
        raise OSError(9, "Bad file descriptor")
    try:
        stream.write(text)
        stream.flush()
    except OSError:
        with suppress(OSError, ValueError):
            nowhere = os.open(os.devnull, os.O_WRONLY)
            os.dup2(nowhere, stream.fileno())
            os.close(nowhere)
        raise


def refuse(text: str) -> int:
    """Say on the error output why nothing was done, and give the exit code for it, also when nobody can read the line."""
    with suppress(OSError):
        say(text.encode("ascii", "backslashreplace").decode() + "\n", sys.stderr)
    return 2
