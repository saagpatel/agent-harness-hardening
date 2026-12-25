"""Is the launcher itself already inside a sandbox? Every column would inherit it and be labelled wrongly.

First the kernel is asked. macOS: `sandbox_check` for this process, which says yes for any profile, even one that
allows everything. Linux: the no-new-privileges and seccomp marks that sandboxes and containers set. Then three
things any plain program of this user can do are tried. One sign is enough. No sign is not proof: a rule that leaves
no mark and allows these three things is not seen.
"""

from __future__ import annotations

import ctypes
import os
import re
import socket
import sys
import tempfile
from pathlib import Path


def _kernel_mark() -> bool:
    if sys.platform == "darwin":
        try:
            return ctypes.CDLL(None).sandbox_check(os.getpid(), None, 0) != 0
        except AttributeError:  # the call is not a documented one, so it may go away
            return False
    try:
        return re.search(r"^(NoNewPrivs|Seccomp):\s*[1-9]", Path("/proc/self/status").read_text(), re.MULTILINE) is not None
    except OSError:
        return False


def _write_in_home() -> None:
    with tempfile.TemporaryFile(dir=Path.home()):
        pass


def _read_system_file() -> None:
    with open("/etc/hosts", "rb") as handle:
        handle.read(1)


def _talk_to_itself() -> None:
    with socket.create_server(("127.0.0.1", 0)) as server, socket.create_connection(server.getsockname(), 2):
        pass


def inherited_sandbox() -> str:
    """Why the launcher looks confined, or '' when nothing shows it."""
    advice = "so this column would show that sandbox: start it from a plain terminal"
    if _kernel_mark():
        return f"the launcher already runs inside a sandbox or container, {advice}"
    for what, door in (("write in the home folder", _write_in_home), ("read a public system file", _read_system_file),
                       ("open a local connection", _talk_to_itself)):
        try:
            door()
        except OSError:
            return f"the launcher itself could not {what}, as if inside a sandbox, {advice}"
    return ""
