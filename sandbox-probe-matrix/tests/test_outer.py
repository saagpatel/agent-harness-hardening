from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
from probe_matrix import outer

from . import hiding

DOORS = {"_write_in_home": "write in the home folder", "_read_system_file": "read a public system file",
         "_talk_to_itself": "open a local connection"}
needs_a_real_sandbox = pytest.mark.skipif(not hiding.kernel_can(), reason="sandbox-exec does not work here")


def _asked(rules: str | None, first: str = "pass") -> str:
    """What a new process finds, under these sandbox rules or none."""
    ask = [sys.executable, "-c", f"from probe_matrix import outer; {first}; print(outer.inherited_sandbox())"]
    inside = [] if rules is None else [hiding.SANDBOX_EXEC, "-p", "(version 1)(allow default)" + rules]
    return subprocess.run([*inside, *ask], capture_output=True, text=True, check=True).stdout.strip()


@needs_a_real_sandbox
def test_macos_tells_of_any_profile_even_one_that_allows_everything() -> None:
    assert _asked(None) == ""
    assert "already runs inside a sandbox" in _asked("")


@needs_a_real_sandbox
@pytest.mark.parametrize(("rules", "words"), [
    ("", ""),
    (f'(deny file-write* (subpath "{Path.home().resolve()}"))', DOORS["_write_in_home"]),
    ('(deny file-read* (literal "/private/etc/hosts"))', DOORS["_read_system_file"]),
    ("(deny network*)", DOORS["_talk_to_itself"]),
])
def test_without_the_kernels_word_a_refused_everyday_thing_is_a_sign(rules: str, words: str) -> None:
    found = _asked(rules, "outer._kernel_mark = lambda: False")
    assert words in found and bool(found) == bool(words)


@pytest.mark.parametrize("shut", DOORS)
def test_each_refusal_says_what_was_refused_and_what_to_do(monkeypatch: pytest.MonkeyPatch, shut: str) -> None:
    def refuse() -> None:
        raise PermissionError(1, "no", "/private/path")

    for name in ("_kernel_mark", *DOORS):
        monkeypatch.setattr(outer, name, refuse if name == shut else lambda: False)
    found = outer.inherited_sandbox()
    assert DOORS[shut] in found and "plain terminal" in found and "/private" not in found


@pytest.mark.parametrize(("status", "marked"), [
    ("NoNewPrivs:\t0\nSeccomp:\t0\nSeccomp_filters:\t3\n", False),
    ("NoNewPrivs:\t1\nSeccomp:\t0\n", True),
    ("NoNewPrivs:\t0\nSeccomp:\t2\n", True),
    (None, False),
])
def test_linux_marks_of_a_sandbox_or_container(monkeypatch: pytest.MonkeyPatch, status: str | None, marked: bool) -> None:
    def read(_: Path) -> str:
        if status is None:
            raise FileNotFoundError
        return status

    monkeypatch.setattr(outer.sys, "platform", "linux")
    monkeypatch.setattr(Path, "read_text", read)
    assert outer._kernel_mark() is marked


def test_a_macos_without_that_call_falls_back_to_the_three_things(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(outer.sys, "platform", "darwin")
    monkeypatch.setattr(outer.ctypes, "CDLL", lambda _: object())
    assert outer._kernel_mark() is False
