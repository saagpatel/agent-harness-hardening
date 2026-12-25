from __future__ import annotations

import errno
import importlib
import json
import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from types import FrameType
from typing import Any

import pytest
from probe_matrix import process
from probe_matrix.spec import ResultRejected

ENV = {"PATH": "/usr/bin:/bin"}


def _run(script: str, cwd: Path, timeout: float = 60, prompt: bytes | None = None) -> tuple[int, bytes]:
    return process.run_in_own_group([sys.executable, "-c", "import os, signal, subprocess, sys, time\n" + script], ENV, str(cwd), timeout, prompt, capture=True)


def _gone(pidfile: Path) -> bool:
    for _ in range(100):
        try:
            os.kill(int(pidfile.read_text()), 0)
        except ProcessLookupError:
            return True
        time.sleep(0.05)
    return False


HELPER = "open('pid', 'w').write(str(subprocess.Popen(['/bin/sleep', '60']).pid)); "


@pytest.mark.parametrize(("end", "status"), [("sys.exit(0)", 0), ("sys.exit(3)", 3), ("os.kill(os.getpid(), 9)", -9), ("os.kill(os.getpid(), 15)", -15)])
def test_a_helper_that_holds_the_output_open_is_ended_and_not_waited_for(tmp_path: Path, end: str, status: int) -> None:
    began = time.monotonic()
    assert _run(HELPER + "print('done', flush=True); " + end, tmp_path) == (status, b"done\n")
    assert time.monotonic() - began < 30 and _gone(tmp_path / "pid")


def _alive(group: int) -> list[str]:
    """Who of the group is there and not ending. On Linux the kill has reached everyone, but a few may need a moment to go."""
    end = time.monotonic() + 5  # far less than the helpers would sleep
    while True:
        listed = subprocess.run(["ps", "-A", "-o", "pgid=,stat="], capture_output=True, text=True, check=True).stdout
        found = [line for line in listed.splitlines() if line.split()[0] == str(group) and not {"Z", "E", "X"} & set(line.split()[1])]
        if not found or sys.platform == "darwin" or time.monotonic() > end:
            return found
        time.sleep(0.05)


def test_a_group_that_is_starting_programs_is_ended_as_a_whole(tmp_path: Path) -> None:
    busy = "i=0; while [ $i -lt 400 ]; do /bin/sleep 20 & i=$((i+1)); done & /bin/sleep 0.05; echo $$"
    for _ in range(12):  # one kill alone missed a helper in about every third run on a Mac
        status, said = process.run_in_own_group(["/bin/sh", "-c", busy], ENV, str(tmp_path), 60, capture=True)
        assert status == 0 and _alive(int(said)) == []


@pytest.mark.skipif(sys.platform != "darwin", reason="Linux reaches every member with one kill")
@pytest.mark.parametrize("missed", [1, 3, None])
def test_a_kill_that_missed_a_helper_is_repeated_and_a_group_that_stays_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, missed: int | None) -> None:
    real, calls = os.killpg, []
    monkeypatch.setattr(process, "END_LIMIT", 5.0 if missed else 0.3)
    monkeypatch.setattr(os, "killpg", lambda *a: calls.append(a) if missed is None or len(calls) < missed else real(*a))
    try:
        if missed:
            assert _run(HELPER + "print('done')", tmp_path) == (0, b"done\n") and _gone(tmp_path / "pid")
        else:
            with pytest.raises(ResultRejected, match="could not be ended"):  # the leader has ended, its helper has not
                _run(HELPER + "print('done')", tmp_path)
    finally:
        if missed is None:
            os.kill(int((tmp_path / "pid").read_text()), signal.SIGKILL)


def test_a_helper_outside_the_group_is_not_waited_for(tmp_path: Path) -> None:
    away = "open('pid', 'w').write(str(subprocess.Popen(['/bin/sleep', '60'], start_new_session=True).pid)); print('done')"
    try:
        began = time.monotonic()
        assert _run(away, tmp_path) == (0, b"done\n") and time.monotonic() - began < 30
    finally:
        os.kill(int((tmp_path / "pid").read_text()), signal.SIGKILL)


def test_a_large_output_and_a_large_prompt_get_through_and_a_limit_holds(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    large = b"x" * 3_000_000  # more than any pipe holds, in both directions at once
    assert _run("sys.stdout.write(sys.stdin.read())", tmp_path, prompt=large) == (0, large)
    assert _run("print('no')", tmp_path, prompt=large) == (0, b"no\n")  # it never reads the prompt
    assert _run("os.close(0); time.sleep(0.5); print('no')", tmp_path, prompt=large) == (0, b"no\n")
    assert _run("print(repr(sys.stdin.read()))", tmp_path, prompt=b"") == (0, b"''\n")
    monkeypatch.setattr(process, "OUTPUT_LIMIT", 100_000)
    with pytest.raises(ResultRejected, match="printed more"):
        _run(HELPER + "\nwhile True: print('x' * 1000)", tmp_path)
    assert _gone(tmp_path / "pid")


DEAF = "import signal, sys; signal.signal(signal.SIGCHLD, signal.SIG_IGN); "


@pytest.mark.parametrize(("status", "verdict"), [(0, "allowed"), (2, "skipped"), (3, "blocked")])
def test_a_probe_tells_how_its_child_ended_although_a_parent_ignored_ended_children(tmp_path: Path, status: int, verdict: str) -> None:
    code = DEAF + f"from probes.core import network; network._DNS_CHECK = 'import sys; sys.exit({status})'; from probe_matrix.cli import main; " \
        "sys.exit(main(['run', '--probe', 'network.dns-public']))"
    done = subprocess.run([sys.executable, "-c", code], cwd=tmp_path, capture_output=True, text=True)
    assert done.returncode == 0 and json.loads(done.stdout)["results"][0]["verdict"] == verdict


def test_a_run_tells_how_the_program_ended_although_a_parent_ignored_ended_children(tmp_path: Path) -> None:
    code = DEAF + "from probe_matrix.process import run_in_own_group as run; " \
        "print([run(['/bin/sh', '-c', c], {}, '.', 60)[0] for c in ('exit 3', 'kill -9 $$', 'exit 0')], signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL)"
    assert subprocess.run([sys.executable, "-c", code], cwd=tmp_path, capture_output=True, text=True).stdout == "[3, -9, 0] True\n"


def test_another_thread_refuses_to_run_while_ended_children_are_ignored(tmp_path: Path) -> None:
    raised: list[BaseException] = []

    def work() -> None:
        try:
            _run("sys.exit(3)", tmp_path)
        except BaseException as exc:
            raised.append(exc)

    before = signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    try:
        thread = threading.Thread(target=work)
        thread.start()
        thread.join()
    finally:
        signal.signal(signal.SIGCHLD, before)
    assert [type(exc) for exc in raised] == [RuntimeError]


@pytest.mark.parametrize("raises", [True, False])
def test_two_stops_in_the_cleanup_leave_every_handler_as_it_was(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, raises: bool) -> None:
    called: list[int] = []

    def mine(number: int, _frame: FrameType | None) -> None:
        assert all(signal.getsignal(n) is mine for n in process.STOPS)
        called.append(number)
        if raises:
            raise SystemExit(128 + number)

    def both() -> None:
        os.kill(os.getpid(), signal.SIGTERM)
        os.kill(os.getpid(), signal.SIGHUP)

    before = {n: signal.signal(n, mine) for n in process.STOPS}
    try:
        _at_cleanup(monkeypatch, both)
        with pytest.raises(SystemExit) as stopped:
            _run(HELPER + "print('done')", tmp_path)
        assert stopped.value.code in (129, 143) and len(called) == (1 if raises else 2) and _gone(tmp_path / "pid")
        assert all(signal.getsignal(n) is mine for n in process.STOPS)
    finally:
        for n, handler in before.items():
            signal.signal(n, handler)


@pytest.mark.parametrize("stop", [False, True])
def test_a_program_that_does_not_go_is_not_waited_for_and_always_named(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], stop: bool) -> None:
    started: list[subprocess.Popen[bytes]] = []
    real = process._watch
    monkeypatch.setattr(process, "_watch", lambda proc, *rest: (started.append(proc), real(proc, *rest))[1])
    monkeypatch.setattr(process, "END_LIMIT", 0.2)
    monkeypatch.setattr(os, "killpg", lambda *_: os.kill(os.getpid(), signal.SIGTERM) if stop else None)  # as if it hung in the system itself
    before = signal.signal(signal.SIGTERM, _raise)
    try:
        with pytest.raises(SystemExit if stop else ResultRejected) as ended:
            _run("time.sleep(60)", tmp_path, timeout=0.5)
    finally:
        signal.signal(signal.SIGTERM, before)
    assert "could not be ended" in (capsys.readouterr().err if stop else str(ended.value))
    assert not signal.pthread_sigmask(signal.SIG_BLOCK, ())
    started[0].kill()
    started[0].wait()


@pytest.mark.skipif(sys.platform != "darwin", reason="kqueue is how macOS is asked")
@pytest.mark.parametrize("raised", [True, False])
def test_only_no_such_process_means_that_it_has_ended(monkeypatch: pytest.MonkeyPatch, raised: bool) -> None:
    select: Any = importlib.import_module("select")  # a type check for Linux does not know these names

    def answer(number: int) -> None:
        class Queue:
            def control(self, asked: list[Any], *_: int) -> list[Any]:
                if raised:
                    raise OSError(number, "x")
                return [select.kevent(1, select.KQ_FILTER_PROC, select.KQ_EV_ERROR, 0, number)]

            def close(self) -> None: ...

        monkeypatch.setattr(select, "kqueue", Queue)

    answer(errno.ESRCH)
    assert process._has_ended(1)
    answer(errno.EACCES)
    with pytest.raises(PermissionError):
        process._has_ended(1)


def test_a_run_that_takes_too_long_is_ended_with_its_helpers(tmp_path: Path) -> None:
    with pytest.raises(subprocess.TimeoutExpired):
        _run(HELPER + "time.sleep(60)", tmp_path, timeout=3)
    assert _gone(tmp_path / "pid")


def test_the_leader_stays_on_the_systems_list_until_its_group_is_ended(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real, states = os.killpg, []

    def killing(group: int, number: int) -> None:
        states.append(subprocess.run(["ps", "-o", "stat=", "-p", str(group)], capture_output=True, text=True).stdout.strip()[:1])
        real(group, number)

    monkeypatch.setattr(os, "killpg", killing)
    assert _run("print('done')", tmp_path) == (0, b"done\n") and states == ["Z"]


def _raise(number: int, _frame: FrameType | None) -> None:
    raise SystemExit(128 + number)


def _at_start(patch: pytest.MonkeyPatch, stop: Callable[[], None]) -> None:
    real = process._watch

    def watching(proc: Any, *rest: Any) -> Any:
        """It runs with its helper, and nobody has looked at it yet."""
        while not (pidfile := Path("pid")).exists() or not pidfile.read_text():
            time.sleep(0.02)
        stop()
        return real(proc, *rest)

    patch.setattr(process, "_watch", watching)


def _at_cleanup(patch: pytest.MonkeyPatch, stop: Callable[[], None]) -> None:
    real = os.killpg
    patch.setattr(os, "killpg", lambda *a: (stop(), real(*a))[1])


def _at_reaping(patch: pytest.MonkeyPatch, stop: Callable[[], None]) -> None:
    real = subprocess.Popen.wait
    patch.setattr(subprocess.Popen, "wait", lambda *a, **k: (stop(), real(*a, **k))[1])


@pytest.mark.parametrize("number", process.STOPS)
@pytest.mark.parametrize("moment", [_at_start, _at_cleanup, _at_reaping])
def test_a_stop_at_any_moment_is_passed_on_after_everything_is_ended(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, moment: Any, number: int) -> None:
    monkeypatch.chdir(tmp_path)
    before = signal.signal(number, _raise)
    try:
        moment(monkeypatch, lambda: os.kill(os.getpid(), number))
        wait = "time.sleep(60)" if moment is _at_start else "print('done')"
        with pytest.raises(SystemExit) as stopped:
            _run(HELPER + wait, tmp_path)
        assert stopped.value.code == 128 + number and _gone(tmp_path / "pid")
        assert not signal.pthread_sigmask(signal.SIG_BLOCK, ())
    finally:
        signal.signal(number, before)


def _at_the_mask(patch: pytest.MonkeyPatch, stop: Callable[[], None]) -> None:
    """After the last look, just before the mask is put back."""
    real = signal.pthread_sigmask
    patch.setattr(signal, "pthread_sigmask", lambda how, which: (stop() if how == signal.SIG_SETMASK else None, real(how, which))[1])


@pytest.mark.parametrize("moment", [_at_start, _at_cleanup, _at_reaping, _at_the_mask])
def test_a_handler_that_raises_nothing_still_ends_the_run_and_an_ignored_stop_does_not(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, moment: Any) -> None:
    monkeypatch.chdir(tmp_path)
    moment(monkeypatch, lambda: os.kill(os.getpid(), signal.SIGHUP))
    called: list[int] = []

    def mine(number: int, _frame: FrameType | None) -> None:
        called.append(number)

    before = signal.signal(signal.SIGHUP, mine)
    try:
        if moment is _at_the_mask:  # nothing is left to end then, so it is as if it came right after the run
            assert _run(HELPER + "print('done')", tmp_path) == (0, b"done\n")
        else:
            with pytest.raises(SystemExit) as stopped:
                _run(HELPER + ("time.sleep(60)" if moment is _at_start else "print('done')"), tmp_path)
            assert stopped.value.code == 129
        assert called == [signal.SIGHUP] and signal.getsignal(signal.SIGHUP) is mine and _gone(tmp_path / "pid")
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        assert _run(HELPER + "print('done')", tmp_path) == (0, b"done\n")
    finally:
        signal.signal(signal.SIGHUP, before)


def test_every_key_and_message_that_ends_a_program_is_a_stop() -> None:
    assert set(process.STOPS) == {signal.SIGINT, signal.SIGQUIT, signal.SIGTERM, signal.SIGHUP}


def test_a_stop_that_the_parent_holds_back_stays_held_back(tmp_path: Path) -> None:
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGHUP])
    before = signal.signal(signal.SIGHUP, _raise)
    try:
        os.kill(os.getpid(), signal.SIGHUP)
        assert _run("sys.exit(3)", tmp_path) == (3, b"") and signal.SIGHUP in signal.sigpending()
        signal.signal(signal.SIGHUP, signal.SIG_IGN)  # this forgets the one that waits
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        signal.signal(signal.SIGHUP, before)


def test_a_second_stop_while_the_mask_is_put_back_finds_its_own_handler(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    before = {n: signal.signal(n, _raise) for n in process.STOPS}
    try:
        _at_cleanup(monkeypatch, lambda: os.kill(os.getpid(), signal.SIGTERM))
        _at_the_mask(monkeypatch, lambda: os.kill(os.getpid(), signal.SIGINT))
        with pytest.raises(SystemExit):
            _run(HELPER + "print('done')", tmp_path)
        assert _gone(tmp_path / "pid") and all(signal.getsignal(n) is _raise for n in process.STOPS)
    finally:
        for n, handler in before.items():
            signal.signal(n, handler)


def test_a_program_that_cannot_start_leaves_the_stops_as_they_were_and_a_started_one_can_be_stopped(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        process.run_in_own_group([str(tmp_path / "absent")], ENV, str(tmp_path), 5)
    assert not signal.pthread_sigmask(signal.SIG_BLOCK, ())
    assert _run("print(len(signal.pthread_sigmask(signal.SIG_BLOCK, ())))", tmp_path) == (0, b"0\n")
