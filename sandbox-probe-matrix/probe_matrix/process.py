"""Run one program in a session of its own, and leave nothing of it behind.

The program that was started (the leader) is watched by itself, not by its output: a helper it leaves behind may hold the
output open for as long as it likes. When the leader has ended, its whole process group is ended, and only then is the leader
taken off the system's list. Until that moment its number, which is also the group's, cannot go to another program.

A stop (Ctrl-C, SIGTERM, SIGHUP) is held back from the start of the program until the group is gone, and looked for in between.
So it never arrives in the middle of a step, and it is passed on as soon as nothing is left to end.
"""

from __future__ import annotations

import errno
import os
import selectors
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from types import FrameType
from typing import IO

from probe_matrix.spec import ResultRejected

STOPS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
OUTPUT_LIMIT = 64 * 1024 * 1024
END_LIMIT = 5.0  # seconds a killed program may take to go
_LOOK = 0.05  # seconds between two looks at the leader, the clock and the stops


def run_in_own_group(argv: list[str], env: dict[str, str], cwd: str, timeout: float, prompt: bytes | None = None,
                     capture: bool = False) -> tuple[int, bytes]:
    """The leader's exit status and what was printed until it ended, as bytes. Error output is never read. Raises
    TimeoutExpired, or ResultRejected if more than OUTPUT_LIMIT is printed. The group is ended in every case."""
    seen: set[int] = set()
    said = bytearray()
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, STOPS)
    # If the news of an ended child is ignored, as a parent may have set it, the system forgets how the child ended.
    deaf = threading.current_thread() is threading.main_thread() and signal.getsignal(signal.SIGCHLD) == signal.SIG_IGN
    if deaf:
        signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    try:
        watched = {int(n) for n in STOPS if n not in mask and signal.getsignal(n) != signal.SIG_IGN}
        proc = subprocess.Popen(argv, env=env, cwd=cwd, start_new_session=True, bufsize=0,
                                stdin=subprocess.DEVNULL if prompt is None else subprocess.PIPE,
                                stdout=subprocess.PIPE if capture else subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                preexec_fn=lambda: signal.pthread_sigmask(signal.SIG_UNBLOCK, STOPS))
        try:
            try:
                stopped = _watch(proc, prompt or b"", said, watched, timeout)
            finally:
                _end_group(proc)
            if proc.stdout and not stopped:
                _read(proc.stdout, said)  # what still lies in the pipe; a program outside the group is not waited for
        finally:
            for pipe in (proc.stdin, proc.stdout):
                if pipe:
                    pipe.close()
    finally:
        if deaf:
            signal.signal(signal.SIGCHLD, signal.SIG_IGN)
        with _noted(seen, {n for n in STOPS if n not in mask}):
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)  # a stop that waited is raised here
    if seen:  # its handler came back without raising anything
        raise SystemExit(128 + min(seen))
    return proc.returncode, bytes(said)


@contextmanager
def _noted(seen: set[int], numbers: set[signal.Signals]) -> Iterator[None]:
    """Note each stop that is delivered in this block, whenever it came, and call its own handler as usual."""
    own = {n: handler for n in numbers if callable(handler := signal.getsignal(n))} if threading.current_thread() is threading.main_thread() else {}

    def note(number: int, frame: FrameType | None) -> None:
        seen.add(number)
        own[signal.Signals(number)](number, frame)

    for n in own:
        signal.signal(n, note)
    try:
        yield
    finally:
        for n, handler in own.items():
            signal.signal(n, handler)


def finished(ended: tuple[int, bytes]) -> bytes:
    """What a program printed, if it ended well. One that failed or was killed may have left a result, but not a whole run."""
    status, said = ended
    if status != 0:
        raise ResultRejected(f"the program did not end normally ({'exit status' if status > 0 else 'signal'} {abs(status)}), so its run does not count")
    return said


def _watch(proc: subprocess.Popen[bytes], left: bytes, said: bytearray, watched: set[int], timeout: float) -> set[int]:
    """Feed and read the leader until it has ended or a stop waits. Gives the stops that wait."""
    end = time.monotonic() + timeout
    with selectors.DefaultSelector() as ready:
        for pipe, wanted in ((proc.stdin, selectors.EVENT_WRITE), (proc.stdout, selectors.EVENT_READ)):
            if pipe:
                os.set_blocking(pipe.fileno(), False)
                ready.register(pipe, wanted)
        while not _has_ended(proc.pid):
            if waiting := {int(n) for n in signal.sigpending()} & watched:
                return waiting
            if time.monotonic() > end:
                raise subprocess.TimeoutExpired("program", timeout)
            for key, _ in ready.select(_LOOK):
                if key.fileobj is proc.stdin and proc.stdin:
                    try:
                        left = left[os.write(proc.stdin.fileno(), left[:4096]):]
                    except BlockingIOError:
                        continue
                    except BrokenPipeError:  # it does not want to read any more
                        left = b""
                    if not left:
                        ready.unregister(proc.stdin)
                        proc.stdin.close()
                elif proc.stdout and _read(proc.stdout, said):
                    ready.unregister(proc.stdout)
    return set()


def _read(pipe: IO[bytes], said: bytearray) -> bool:
    """Take what lies in the pipe now. True when nobody can write to it any more."""
    while True:
        try:
            part = os.read(pipe.fileno(), 65536)
        except BlockingIOError:
            return False
        said += part
        if len(said) > OUTPUT_LIMIT:
            raise ResultRejected("the program printed more than this program is willing to keep")
        if not part:
            return True


def _has_ended(pid: int) -> bool:
    """Has our child ended? It is only looked at and stays on the system's list."""
    if sys.platform == "darwin":  # Python has waitid there only since 3.13
        import select

        queue = select.kqueue()
        try:
            events = queue.control([select.kevent(pid, select.KQ_FILTER_PROC, select.KQ_EV_ADD, select.KQ_NOTE_EXIT)], 1, 0)
        except ProcessLookupError:
            return True
        finally:
            queue.close()
        for event in events:
            if event.flags & select.KQ_EV_ERROR and event.data != errno.ESRCH:  # "no such process" is how an ended one is reported
                raise OSError(event.data, os.strerror(event.data))
        return bool(events)
    return os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None


def _end_group(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):  # macOS says one of these when only the ended leader is left
        pass
    try:
        proc.wait(timeout=END_LIMIT)
    except subprocess.TimeoutExpired:  # it hangs in the system itself, for example on a stalled disk
        raise ResultRejected("the program could not be ended, so it may still be there") from None
