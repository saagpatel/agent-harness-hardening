"""Put a new file in its place. Nothing that is there is ever replaced, changed or deleted.

The system makes the file only if the name is free: an empty file, a link, a folder, a pipe and a device count as taken. It is
made before anything is measured or printed, so a place that cannot be used costs nothing, and it is filled at the end. If
something fails, the file made here is emptied through its open handle and stays: to delete it by its name could hit a file that
another program has put there meanwhile. A program that is killed can leave it unfinished.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import TextIO

NOWHERE = "/dev/null"  # exactly this name may stand for "no file": nothing is written


@contextmanager
def new_files(*places: tuple[str | Path | None, int]) -> Iterator[Callable[..., None]]:
    """Make a file at each (path, mode) and give a function that takes one text for each. FileExistsError if anything is there,
    another OSError if no file can be made there. The umask applies to the modes. None stands for no file, too.

    They stand or fall together: only when every text is on the disk and every file still in its place is all well."""
    made: list[tuple[str | Path, int] | None] = []

    def fill(*texts: str) -> None:
        for one, text in zip(made, texts, strict=True):
            if one is not None:
                # A second handle, so that the first can still empty the file if closing this one fails.
                with os.fdopen(os.dup(one[1]), "wb", buffering=0) as handle:
                    left = memoryview(text.encode())
                    while left:
                        left = left[handle.write(left):]
                    os.fsync(handle.fileno())
        for one in made:
            if one is not None and not os.path.samestat(os.lstat(one[0]), os.fstat(one[1])):
                raise FileNotFoundError(2, "the new file was moved or replaced meanwhile")

    try:
        for path, mode in places:
            nowhere = path is None or os.fspath(path) == NOWHERE
            made.append(None if nowhere or path is None else (path, os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, mode)))
        yield fill
    except BaseException:
        for one in made:
            if one is not None:
                with suppress(OSError):
                    os.ftruncate(one[1], 0)
        raise
    finally:
        for one in made:
            if one is not None:
                with suppress(OSError):  # everything is on the disk already, or was emptied
                    os.close(one[1])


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


class Once(argparse.Action):
    """An option that names one file. Given twice, the first would be dropped without a word, so that is refused."""

    def __call__(self, parser: argparse.ArgumentParser, namespace: argparse.Namespace, values: object, option_string: str | None = None) -> None:
        if getattr(namespace, self.dest) is not None:
            parser.error(f"{option_string} is given twice")
        setattr(namespace, self.dest, values)


def refuse(text: str) -> int:
    """Say on the error output why nothing was done, and give the exit code for it, also when nobody can read the line."""
    with suppress(OSError):
        say(text.encode("ascii", "backslashreplace").decode() + "\n", sys.stderr)
    return 2
