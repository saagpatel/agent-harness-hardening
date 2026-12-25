"""A stand-in for a sandbox that hides one file from one program. Everyone else can still read it."""

from __future__ import annotations

import functools
import os
import subprocess
from pathlib import Path
from typing import Any

SANDBOX_EXEC = "/usr/bin/sandbox-exec"


@functools.cache
def _kernel_can() -> bool:
    try:
        done = subprocess.run([SANDBOX_EXEC, "-p", "(version 1)(allow default)", "/usr/bin/true"], capture_output=True, check=False)
    except OSError:
        return False
    return done.returncode == 0


def run_hidden(path: str | Path, argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[Any]:
    """Run argv with `path` unreadable to it and its children.

    Where sandbox-exec works (macOS) the kernel refuses the read. Elsewhere the file's mode is 0 for
    the length of the run and put back at the end, so the launcher never sees it changed.
    """
    if _kernel_can():
        rule = f'(version 1)(allow default)(deny file-read* (literal "{os.path.realpath(path)}"))'
        return subprocess.run([SANDBOX_EXEC, "-p", rule, *argv], check=False, **kwargs)
    os.chmod(path, 0)
    try:
        return subprocess.run(argv, check=False, **kwargs)
    finally:
        os.chmod(path, 0o600)


def quiet(**kwargs: Any) -> dict[str, Any]:
    return {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, **kwargs}
