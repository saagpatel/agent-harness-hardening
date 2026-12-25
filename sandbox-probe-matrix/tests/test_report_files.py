"""What `report` and `run` write: whole new files, never over anything, and at most empty ones after a failure."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from probe_matrix import cli, files, report
from probe_matrix.cli import main



def _grid(verdict: str = "allowed", mode: str = "default", host: str = "a" * 12) -> dict[str, Any]:
    harness, mode = ("shell", mode) if mode == "default" else ("codex", "read-only")
    row = {"probe_id": "files.hosts-read", "category": "files", "verdict": verdict, "detail": "", "harness": harness, "mode": mode, "elapsed_ms": 1}
    return {"schema": "spm/v1", "generated_at": 1.0, "harness": harness, "mode": mode, "host_fingerprint": host, "results": [row]}


@pytest.fixture(autouse=True)
def _place(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    for name, grids in (("g", _grid()), ("dry", _grid("skipped")), ("dry2", _grid("skipped", "other")), ("unsure", _grid("error", "other")), ("far", _grid(mode="other", host="b" * 12)),
                        ("nothing", []), ("odd results", _grid(mode="other") | {"results": {}}), ("two lines", _grid(mode="other") | {"results": [], "blank_reason": "one\ntwo"}),
                        ("blank with cells", _grid(mode="other") | {"blank_reason": "x"}), ("odd reason", _grid(mode="other") | {"blank_reason": False}),
                        ("spaces", _grid(mode="other") | {"results": [], "blank_reason": "  "}), ("other test", [_grid() | {"results": [_grid()["results"][0] | {"probe_id": "files.other"}]}]), ("late", _grid() | {"generated_at": "nan"}), ("list", [_grid()]), ("dry list", [_grid("skipped")]), ("half", [{"schema": "spm/v1"}]), ("stock", ["laptop"])):
        Path(name).write_text(json.dumps(grids))
    report.save_baseline([_grid("blocked")], "base")
    Path("note").write_text("mine")
    Path("empty").touch()
    Path("link").symlink_to("g")
    Path("loose").symlink_to("nothing there")
    Path("folder").mkdir()
    os.mkfifo("pipe")


def _all() -> dict[str, tuple[bytes, int, int]]:
    return {str(path): (path.read_bytes() if path.is_file() else b"", path.lstat().st_mode, path.lstat().st_ino) for path in Path.cwd().rglob("*")}


def _only_empty(before: dict[str, tuple[bytes, int, int]], *names: str) -> bool:
    """Everything is as before, but for these new files, which are empty."""
    after = _all()
    new = {str(Path(name).absolute()) for name in names}
    return set(after) - set(before) == new and all(after[name] == before[name] for name in before) and not any(after[name][0] for name in new)


COMMANDS = [["report", "--grid", "g", "--html"], ["report", "--grid", "g", "--save-baseline"], ["run", "--dry-run", "--out"]]
command_ = pytest.mark.parametrize("command", COMMANDS)


@command_
@pytest.mark.parametrize("place", ["g", "note", "base", "list", "link", "loose", "folder", "empty", "pipe", "/dev/zero", "/dev/../dev/null"])
def test_a_place_that_is_taken_is_refused_before_any_work(command: list[str], place: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(cli, "run_cell", lambda *_, **__: pytest.fail("measured"))
    before = _all()
    assert main([*command, place]) == 2
    out, err = capsys.readouterr()
    assert out == "" and err.count("\n") == 1 and _all() == before and "already exists" in err


@command_
def test_a_place_that_cannot_hold_a_file_is_refused_before_any_work(command: list[str], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(cli, "run_cell", lambda *_, **__: pytest.fail("measured"))
    before = _all()
    for place in ("missing/new", "missing/../note", "missing/../new", "note/new", "new/", "/dev/null/", "folder/", "..", "", "x" * 300):
        assert main([*command, place]) == 2, place
        out, err = capsys.readouterr()
        assert out == "" and err.count("\n") == 1 and str(Path.cwd()) not in err and _all() == before


@command_
def test_a_free_place_gets_the_whole_file_and_the_name_for_nowhere_gets_nothing(command: list[str]) -> None:
    Path("plain").touch()
    before = _all()
    assert main([*command, "/dev/null"]) == 0 and _all() == before
    assert main([*command, "new"]) == 0 and set(_all()) - set(before) == {str(Path("new").absolute())}
    text, mode = Path("new").read_text(), Path("new").stat().st_mode & 0o777
    if "--save-baseline" in command:
        assert report.load_baseline("new") and mode == 0o600
    else:
        assert text.endswith(("</html>", "}\n")) and mode == Path("plain").stat().st_mode & 0o777


@command_
def test_a_file_put_in_the_place_meanwhile_survives(command: list[str], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    before, real = _all(), os.fsync

    def late(handle: int) -> None:
        real(handle)
        Path("new").unlink()
        Path("new").write_text("someone else's")

    monkeypatch.setattr(files.os, "fsync", late)
    assert main([*command, "new"]) == 2 and capsys.readouterr().err.count("\n") == 1
    assert Path("new").read_text() == "someone else's" and set(_all()) - set(before) == {str(Path("new").absolute())}


@pytest.mark.parametrize("nth", [1, 2])
def test_when_closing_one_of_two_outputs_fails_both_are_empty(nth: int, monkeypatch: pytest.MonkeyPatch) -> None:
    before, real, closed = _all(), os.fdopen, []

    class Broken:
        def __init__(self, handle: Any) -> None:
            self.handle = handle

        def __enter__(self) -> Any:
            return self.handle

        def __exit__(self, *_: object) -> None:
            self.handle.close()
            closed.append(1)
            if len(closed) == nth:
                raise OSError(5, "Input/output error")

    monkeypatch.setattr(files.os, "fdopen", lambda *args, **more: Broken(real(*args, **more)))
    assert main(["report", "--grid", "g", "--html", "page", "--save-baseline", "new"]) == 2
    assert len(closed) == nth and _only_empty(before, "page", "new")


def test_a_comparison_with_something_red_needs_no_terminal() -> None:
    before = _all()
    args = [sys.executable, "-m", "probe_matrix", "report", "--grid", "g", "--baseline", "base", "--diff", "--html", "new"]
    done = subprocess.run(["/bin/sh", "-c", 'exec "$@" >&-', "sh", *args], stderr=subprocess.PIPE, text=True)
    assert done.returncode == 2 and "output could not be written" in done.stderr and done.stderr.count("\n") == 1 and _only_empty(before, "new")


@command_
def test_a_write_that_fails_leaves_an_empty_file(command: list[str], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    made = []

    def full(*_: object) -> None:
        made.append(Path("new").stat().st_size)
        raise OSError(28, "No space left on device")

    before = _all()
    monkeypatch.setattr(files.os, "fsync", full)
    assert main([*command, "new"]) == 2 and _only_empty(before, "new") and made and made[0] > 0
    assert capsys.readouterr().err.count("\n") == 1


def test_a_stopped_run_leaves_an_empty_file(monkeypatch: pytest.MonkeyPatch) -> None:
    def stopped(*_: object, **__: object) -> None:
        raise KeyboardInterrupt

    before = _all()
    monkeypatch.setattr(cli, "run_cell", stopped)
    with pytest.raises(KeyboardInterrupt):
        main(["run", "--dry-run", "--out", "new"])
    assert _only_empty(before, "new")


@pytest.mark.parametrize("fails", ["page full", "new full", "page replaced", "new replaced", "page replaced-late"])
def test_when_one_of_two_outputs_fails_both_are_empty(fails: str, monkeypatch: pytest.MonkeyPatch) -> None:
    before, real, calls = _all(), os.fsync, []
    name, how = fails.split()

    def last(handle: int) -> None:
        real(handle)
        calls.append(handle)
        if len(calls) == (2 if how == "replaced-late" else ["page", "new"].index(name) + 1):
            if how == "full":
                raise OSError(28, "No space left on device")
            Path(name).rename("moved")
            Path(name).write_text("someone else's")

    monkeypatch.setattr(files.os, "fsync", last)
    assert main(["report", "--grid", "g", "--html", "page", "--save-baseline", "new"]) == 2 and len(calls) >= 1
    if how == "full":
        assert _only_empty(before, "page", "new")
    else:
        assert Path(name).read_text() == "someone else's"
        assert [Path(other).read_text() for other in ("moved", "new" if name == "page" else "page")] == ["", ""]


@pytest.mark.parametrize(("args", "words"), [
    (["--save-baseline", "new", "--html", "new"], "name the same file"), (["--save-baseline", "new", "--html", "./folder/../new"], "name the same file"),
    (["--grid", "nothing"], "empty list"), (["--grid", "odd results"], "the shape"), (["--baseline", "odd results", "--diff"], "list of grids"),
    (["--grid", "two lines", "--save-baseline", "new"], "the shape"), (["--grid", "blank with cells"], "cells although"), (["--grid", "odd reason", "--save-baseline", "new"], "the shape"),
    (["--grid", "spaces", "--baseline", "base", "--diff"], "the shape"),
    (["--diff", "--baseline", "other test"], "no test in common"),
    (["--grid", "dry2", "--save-baseline", "new"], "every grid an answer"), (["--baseline", "dry list", "--diff"], "every grid an answer"),
    (["--grid", "unsure", "--save-baseline", "new"], "every grid an answer"), (["--grid", "far", "--save-baseline", "new"], "different machines"),
    *(([*option, name], "") for option in (["--grid"], ["--baseline"], ["--diff", "--baseline"]) for name in ("late", "half", "stock", "note", "empty", "missing", "folder")),
    (["--baseline", "nothing"], "list of grids"), (["--baseline", "nothing", "--save-baseline", "nothing"], "list of grids"), (["--diff"], "requires"),
])
def test_a_refused_report_is_one_line_and_changes_nothing(args: list[str], words: str) -> None:
    before = _all()
    extra = [] if "--html" in args else ["--html", "page"]
    done = subprocess.run([sys.executable, "-m", "probe_matrix", "report", "--grid", "g", *args, *extra], capture_output=True, text=True)
    assert (done.returncode, done.stdout, done.stderr.count("\n")) == (2, "", 1) and words in done.stderr and str(Path.cwd()) not in done.stderr
    assert _only_empty(before, *(["new"] if "same file" in words else []))


def _damaged() -> dict[str, str]:
    """Files that must not be used, each with one fault."""
    good, row = json.dumps(_grid()), json.dumps(_grid()["results"][0])
    return {
        "same field twice": good.replace('"verdict": "allowed"', '"verdict": "blocked", "verdict": "allowed"'),
        "same test twice": good.replace(row, f"{row}, {row}"),
        "same column twice": f"{good}, {good.replace('files.hosts-read', 'files.other')}",
        "row of another column": good.replace(row, row.replace('"default"', '"other"')),
        "other schema": good.replace("spm/v1", "spm/v2"),
        "odd machine": good.replace("a" * 12, "a" * 11),
        "odd time": good.replace('"elapsed_ms": 1', '"elapsed_ms": Infinity'),
        "deep": "[" * 100_000,
        "not text": "\udcff",
    }


@pytest.mark.parametrize("option", ["--grid", "--baseline"])
@pytest.mark.parametrize("fault", _damaged())
def test_a_damaged_file_is_refused_in_one_line(option: str, fault: str, capsys: pytest.CaptureFixture[str]) -> None:
    text = _damaged()[fault]
    Path("bad").write_bytes((text if fault == "deep" else f"[{text}]").encode(errors="surrogateescape"))
    before = _all()
    given = ["--grid", "bad"] if option == "--grid" else ["--grid", "g", "--baseline", "bad", "--diff"]
    assert main(["report", *given, "--html", "new"]) == 2 and _all() == before
    out, err = capsys.readouterr()
    assert out == "" and err.count("\n") == 1


def test_a_reason_that_could_steer_the_terminal_is_refused(capsys: pytest.CaptureFixture[str]) -> None:
    Path("odd").write_text(json.dumps(_grid() | {"blank_reason": "x\x1b[2J", "results": []}))
    before = _all()
    assert main(["report", "--grid", "odd", "--html", "new"]) == 2 and _all() == before
    out, err = capsys.readouterr()
    assert out == "" and "the shape" in err and "\x1b" not in err


@command_
def test_a_file_written_in_small_pieces_is_whole(command: list[str], monkeypatch: pytest.MonkeyPatch) -> None:
    assert main([*command, "whole"]) == 0
    real = os.fdopen

    class Slow:
        def __init__(self, handle: Any) -> None:
            self.handle = handle

        def __enter__(self) -> Slow:
            return self

        def __exit__(self, *_: object) -> None:
            self.handle.close()

        def fileno(self) -> int:
            return self.handle.fileno()

        def write(self, data: memoryview) -> int:
            return self.handle.write(data[:7])

    monkeypatch.setattr(files.os, "fdopen", lambda *args, **more: Slow(real(*args, **more)))
    assert main([*command, "new"]) == 0
    whole, new = Path("whole").read_text(), Path("new").read_text()
    assert len(new) > 7 and (new[:7], new[-7:]) == (whole[:7], whole[-7:])


@command_
def test_a_link_to_the_moved_file_does_not_count_as_the_file(command: list[str], monkeypatch: pytest.MonkeyPatch) -> None:
    real = os.fsync

    def swap(handle: int) -> None:
        real(handle)
        Path("new").rename("moved")
        Path("new").symlink_to("moved")

    monkeypatch.setattr(files.os, "fsync", swap)
    assert main([*command, "new"]) == 2 and Path("new").is_symlink() and Path("moved").read_bytes() == b""


def test_a_baseline_saved_from_python_is_only_for_its_owner() -> None:
    assert Path("base").stat().st_mode & 0o777 == 0o600
    for grids in ([], [_grid() | {"results": [], "blank_reason": "x"}]):
        with pytest.raises(ValueError):
            report.save_baseline(grids, "none")
        assert not Path("none").exists()


@pytest.mark.parametrize("command", [["report", "--grid", "g", "--diff", "--baseline"], ["report", "--grid", "g", "--html"], ["report", "--grid", "g", "--save-baseline"], ["run", "--dry-run", "--out"]])
def test_an_option_for_one_file_is_refused_when_given_twice(command: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    """With two baselines, a cell that opened against the first would never be mentioned."""
    report.save_baseline([_grid()], "same")
    first, before = ("base" if "--baseline" in command else "new"), _all()
    with pytest.raises(SystemExit) as stopped:
        main([*command, first, command[-1], "same" if "--baseline" in command else "new2"])
    out, err = capsys.readouterr()
    assert stopped.value.code == 2 and out == "" and f"{command[-1]} is given twice" in err and _all() == before


def test_a_stop_while_the_second_output_is_written_leaves_both_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    before, real, calls = _all(), os.fsync, []

    def stopped(handle: int) -> None:
        real(handle)
        calls.append(handle)
        if len(calls) == 2:
            raise KeyboardInterrupt

    monkeypatch.setattr(files.os, "fsync", stopped)
    with pytest.raises(KeyboardInterrupt):
        main(["report", "--grid", "g", "--html", "page", "--save-baseline", "new"])
    assert _only_empty(before, "page", "new")


def test_an_empty_list_is_not_saved_as_a_baseline(capsys: pytest.CaptureFixture[str]) -> None:
    before = _all()
    assert main(["report", "--grid", "nothing", "--save-baseline", "new"]) == 2 and _all() == before
    assert capsys.readouterr().err.count("\n") == 1


def test_names_that_the_disk_takes_for_one_are_one_place(capsys: pytest.CaptureFixture[str]) -> None:
    folds, before = Path("NOTE").exists(), _all()
    assert main(["report", "--grid", "g", "--html", "new", "--save-baseline", "NEW"]) == (2 if folds else 0)
    assert not folds or (_only_empty(before, "new") and "name the same file" in capsys.readouterr().err)


@pytest.mark.parametrize("closed", ["reader gone", "not open"])
@command_
def test_an_output_that_nobody_reads_is_one_line_and_leaves_an_empty_file(command: list[str], closed: str) -> None:
    before = _all()
    reader, writer = os.pipe()
    os.close(reader)
    args = [sys.executable, "-m", "probe_matrix", *command, "new"]
    if closed == "not open":
        args = ["/bin/sh", "-c", 'exec "$@" >&-', "sh", *args]
    done = subprocess.run(args, stdout=writer, stderr=subprocess.PIPE, text=True)
    os.close(writer)
    assert (done.returncode, done.stderr.count("\n")) == (2, 1) and _only_empty(before, "new")


def _with_no_reader_for_errors(*args: str) -> list[subprocess.CompletedProcess[bytes]]:
    """The command once with its error output closed, and once with a pipe whose reader is gone."""
    command = [sys.executable, "-m", "probe_matrix", *args]
    reader, writer = os.pipe()
    os.close(reader)
    done = [subprocess.run(["/bin/sh", "-c", 'exec "$@" 2>&-', "sh", *command], stdout=subprocess.PIPE), subprocess.run(command, stdout=subprocess.PIPE, stderr=writer)]
    os.close(writer)
    return done


def test_a_run_whose_messages_nobody_reads_still_gives_whole_json() -> None:
    for done in _with_no_reader_for_errors("run", "--dry-run"):
        assert done.returncode == 0 and json.loads(done.stdout)["results"]


def test_a_refusal_that_nobody_reads_or_that_holds_odd_signs_still_ends_with_2() -> None:
    before = _all()
    for args in (["report", "--grid", "missing"], ["report", "--grid", "g", "--html", "note"], ["run", "--dry-run", "--out", "note"]):
        assert [(done.returncode, done.stdout) for done in _with_no_reader_for_errors(*args)] == [(2, b"")] * 2
    Path("odd").write_text(json.dumps(_grid() | {"blank_reason": "caf\u00e9", "results": []}))
    done = subprocess.run([sys.executable, "-m", "probe_matrix", "report", "--grid", "odd", "--save-baseline", "new"], capture_output=True, env={**os.environ, "PYTHONIOENCODING": "ascii"})
    assert (done.returncode, done.stdout, done.stderr.count(b"\n")) == (2, b"", 1) and b"caf\\xe9" in done.stderr
    Path("odd").unlink()
    assert _all() == before


def test_a_text_that_the_terminal_cannot_show_is_one_line_and_leaves_an_empty_file() -> None:
    Path("odd").write_text(json.dumps(_grid() | {"blank_reason": "caf\u00e9", "results": []}))
    before = _all()
    done = subprocess.run([sys.executable, "-m", "probe_matrix", "report", "--grid", "odd", "--html", "new"], capture_output=True, env={**os.environ, "PYTHONIOENCODING": "ascii"})
    assert done.returncode == 2 and b"cannot show" in done.stderr and done.stderr.count(b"\n") == 1 and _only_empty(before, "new")


def test_a_comparison_needs_a_shared_column_from_one_machine(capsys: pytest.CaptureFixture[str]) -> None:
    for grids, words in (([_grid(mode="other")], "in common"), ([_grid(mode="other", host="b" * 12)], "in common"), ([_grid(host="b" * 12)], "cross-host")):
        Path("now").write_text(json.dumps(grids))
        assert main(["report", "--grid", "now", "--baseline", "base", "--diff"]) == 2 and words in capsys.readouterr().err
    Path("old").write_text(json.dumps([_grid("blocked"), _grid(mode="other", host="b" * 12)]))  # an older version saved such a one
    assert main(["report", "--grid", "g", "--baseline", "old", "--diff"]) == 0
