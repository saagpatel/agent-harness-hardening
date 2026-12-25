"""Replace a file that an earlier run wrote: the whole new one or the old one, and nothing that is not ours."""

from __future__ import annotations

import os
import secrets
import stat
from collections.abc import Callable
from pathlib import Path

LOOK = 16 * 1024 * 1024  # a file larger than this was not written here


class NotOurs(ValueError):
    """There is a file in that place, and it is not one this program would replace."""


def may_replace(path: str | Path, ours: Callable[[bytes], bool]) -> None:
    """Raise NotOurs if a file is there that `ours` does not know. No file, an empty one and a device like /dev/null are fine."""
    try:
        if not stat.S_ISREG(os.stat(path).st_mode):
            return
    except FileNotFoundError:
        return
    with open(path, "rb") as handle:
        data = handle.read(LOOK + 1)
    if data and (len(data) > LOOK or not ours(data)):
        raise NotOurs("the output file already exists and is not of the kind that would be written there; not replacing it")


def replace_file(path: str | Path, text: str) -> None:
    """Write the text next to the file and put it in its place in one step. A link stays a link, and the file keeps its mode."""
    target = os.path.realpath(path)
    try:
        mode = os.stat(target).st_mode
    except FileNotFoundError:
        mode = None
    if mode is not None and not stat.S_ISREG(mode):
        Path(target).write_text(text, encoding="utf-8")  # a device takes it, a folder refuses it
        return
    part = os.path.join(os.path.dirname(target), f".spm-part-{secrets.token_hex(8)}")
    try:
        with open(part, "x", encoding="utf-8") as handle:
            if mode is not None:
                os.fchmod(handle.fileno(), stat.S_IMODE(mode))
            handle.write(text)
        os.replace(part, target)
    except BaseException:
        try:
            os.unlink(part)
        except OSError:
            pass
        raise
