"""A stand-in for a sandbox that hides one file from one program. Everyone else can still read it."""

from __future__ import annotations

import functools
import os
import subprocess
from pathlib import Path
from typing import Any

SANDBOX_EXEC = "/usr/bin/sandbox-exec"


@functools.cache
def kernel_can() -> bool:
    try:
        return subprocess.run([SANDBOX_EXEC, "-p", "(version 1)(allow default)", "/usr/bin/true"], capture_output=True).returncode == 0
    except OSError:
        return False


def run_hidden(path: str | Path, argv: list[str], writable: list[str] | None = None, **kwargs: Any) -> None:
    """Run argv with `path` unreadable to it and its children, and nothing else changed. With `writable`, and where the kernel
    can do it, writing works only in these places and in /dev.

    Where sandbox-exec works (macOS) the kernel refuses the read. Elsewhere the file's mode is 0 for
    the length of the run and put back at the end, so nobody else ever sees it changed.
    """
    kwargs = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, **kwargs}
    if kernel_can():
        rule = f'(version 1)(allow default)(deny file-read* (literal "{os.path.realpath(path)}"))'
        if writable is not None:
            rule += "(deny file-write*)" + "".join(f'(allow file-write* (subpath "{os.path.realpath(place)}"))' for place in ("/dev", *writable))
        subprocess.run([SANDBOX_EXEC, "-p", rule, *argv], **kwargs)
        return
    os.chmod(path, 0)
    try:
        subprocess.run(argv, **kwargs)
    finally:
        os.chmod(path, 0o600)
