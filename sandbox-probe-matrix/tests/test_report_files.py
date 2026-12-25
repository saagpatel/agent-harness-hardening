"""What `report` and `run` write: whole new files, never over anything, and nothing after a refusal."""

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

from .test_report import save_baseline


def _grid(verdict: str = "allowed", mode: str = "default", host: str = "a" * 12) -> dict[str, Any]:
    harness, mode = ("shell", mode) if mode == "default" else ("codex", "read-only")
    row = {"probe_id": "files.hosts-read", "category": "files", "verdict": verdict, "detail": "", "harness": harness, "mode": mode, "elapsed_ms": 1}
    return {"schema": "spm/v1", "generated_at": 1.0, "harness": harness, "mode": mode, "host_fingerprint": host, "results": [row]}


@pytest.fixture(autouse=True)
def _place(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    for name, grids in (("g", _grid()), ("dry", _grid("skipped")), ("dry2", _grid("skipped", "other")), ("unsure", _grid("error", "other")), ("far", _grid(mode="other", host="b" * 12)),
                        ("nothing", []), ("late", _grid() | {"generated_at": "nan"}), ("list", [_grid()]), ("half", [{"schema": "spm/v1"}]), ("stock", ["laptop"])):
        Path(name).write_text(json.dumps(grids))
    save_baseline([_grid("blocked")], "base")
    Path("note").write_text("mine")
    Path("empty").touch()
    Path("link").symlink_to("g")
    Path("loose").symlink_to("nothing there")
    Path("folder").mkdir()
    os.mkfifo("pipe")


def _all() -> dict[str, tuple[bytes, int, int]]:
    return {str(path): (path.read_bytes() if path.is_file() else b"", path.lstat().st_mode, path.lstat().st_ino) for path in Path.cwd().rglob("*")}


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
    for place in ("missing/new", "missing/../note", "missing/../new", "note/new", "new/", "/dev/null/", "folder/", "..", ""):
        assert main([*command, place]) == 2, place
        out, err = capsys.readouterr()
        assert out == "" and err.count("\n") == 1 and str(Path.cwd()) not in err and _all() == before

    def without(*_: object, **__: object) -> None:
        raise OSError(45, "Operation not supported")

    monkeypatch.setattr(files.os, "link", without)  # a disk without hard links
    assert main([*command, "new"]) == 2 and capsys.readouterr().out == "" and _all() == before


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
def test_a_file_that_appears_meanwhile_survives(command: list[str], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    real = files._write

    def late(folder: int, name: str, *rest: Any) -> None:
        real(folder, name, *rest)
        if name == "part":
            Path("new").write_text("someone else's")

    monkeypatch.setattr(files, "_write", late)
    before = _all()
    assert main([*command, "new"]) == 2 and "already exists" in capsys.readouterr().err
    assert Path("new").read_text() == "someone else's" and set(_all()) - set(before) == {str(Path("new").absolute())}


@command_
def test_a_write_that_fails_leaves_nothing_and_a_folder_of_someone_else_stays(command: list[str], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    def full(*_: object, **__: object) -> None:
        raise OSError(28, "No space left on device")

    before = _all()
    with monkeypatch.context() as patch:
        patch.setattr(files.os, "fsync", full)
        assert main([*command, "new"]) == 2 and _all() == before
    monkeypatch.setattr(files.secrets, "token_hex", lambda _: "x")
    Path(".spm-part-x").mkdir()
    Path(".spm-part-x/kept").write_text("someone else's")
    before = _all()
    assert main([*command, "new"]) == 2 and _all() == before and "Traceback" not in capsys.readouterr().err


def test_a_private_folder_that_is_swapped_is_neither_used_nor_removed(monkeypatch: pytest.MonkeyPatch) -> None:
    real = os.mkdir

    def swapped(name: Any, mode: int = 0o777, **more: Any) -> None:
        real(name, 0o777, **more)
        os.chmod(name, 0o777)

    with monkeypatch.context() as patch:
        patch.setattr(files.os, "mkdir", swapped)
        with pytest.raises(PermissionError):
            files.write_new("new", "text")
    assert not Path("new").exists() and len(list(Path.cwd().glob(".spm-part-*"))) == 1
    real_write = files._write

    def moved(folder: int, name: str, *rest: Any) -> None:
        real_write(folder, name, *rest)
        own = next(path for path in Path.cwd().glob(".spm-part-*") if any(path.iterdir()))
        own.rename("moved")
        own.mkdir()

    monkeypatch.setattr(files, "_write", moved)
    files.write_new("new", "text")
    assert Path("new").read_text() == "text" and not any(Path("moved").iterdir()) and len(list(Path.cwd().glob(".spm-part-*"))) == 2


@pytest.mark.parametrize(("args", "words"), [
    (["--save-baseline", "new", "--html", "new"], "name the same file"), (["--save-baseline", "new", "--html", "./folder/../new"], "name the same file"),
    (["--grid", "dry2", "--save-baseline", "new"], "every grid an answer"),
    (["--grid", "unsure", "--save-baseline", "new"], "every grid an answer"), (["--grid", "far", "--save-baseline", "new"], "different machines"),
    *(([*option, name], "") for option in (["--grid"], ["--baseline"], ["--diff", "--baseline"]) for name in ("late", "half", "stock", "note", "empty", "missing", "folder")),
    (["--baseline", "nothing"], "list of grids"), (["--baseline", "nothing", "--save-baseline", "nothing"], "list of grids"), (["--diff"], "requires"),
])
def test_a_refused_report_is_one_line_and_changes_nothing(args: list[str], words: str) -> None:
    before = _all()
    extra = [] if "--html" in args else ["--html", "page"]
    done = subprocess.run([sys.executable, "-m", "probe_matrix", "report", "--grid", "g", *args, *extra], capture_output=True, text=True)
    assert (done.returncode, done.stdout, done.stderr.count("\n")) == (2, "", 1) and words in done.stderr and str(Path.cwd()) not in done.stderr and _all() == before


def test_an_empty_list_is_not_saved_as_a_baseline(capsys: pytest.CaptureFixture[str]) -> None:
    before = _all()
    assert main(["report", "--grid", "nothing", "--save-baseline", "new"]) == 2 and _all() == before
    assert capsys.readouterr().err.count("\n") == 1


def test_names_that_the_disk_takes_for_one_are_one_place() -> None:
    folds = Path("NOTE").exists()
    assert files.same_place("new", "NEW") == folds and not files.same_place("new", "folder/new") and not files.same_place("/dev/null", "/dev/null")


@pytest.mark.parametrize("closed", ["reader gone", "not open"])
@command_
def test_an_output_that_nobody_reads_is_one_line_and_no_new_baseline(command: list[str], closed: str) -> None:
    before = _all()
    reader, writer = os.pipe()
    os.close(reader)
    args = [sys.executable, "-m", "probe_matrix", *(command[:-1] if command[0] == "run" else [*command, "new"])]
    if closed == "not open":
        args = ["/bin/sh", "-c", 'exec "$@" >&-', "sh", *args]
    done = subprocess.run(args, stdout=writer, stderr=subprocess.PIPE, text=True)
    os.close(writer)
    assert (done.returncode, done.stderr.count("\n")) == (2, 1) and _all() == before


def test_a_text_that_the_terminal_cannot_show_is_one_line_and_changes_nothing() -> None:
    Path("odd").write_text(json.dumps(_grid() | {"blank_reason": "caf\u00e9", "results": []}))
    before = _all()
    done = subprocess.run([sys.executable, "-m", "probe_matrix", "report", "--grid", "odd", "--html", "new"], capture_output=True, env={**os.environ, "PYTHONIOENCODING": "ascii"})
    assert done.returncode == 2 and b"cannot show" in done.stderr and done.stderr.count(b"\n") == 1 and _all() == before


def test_a_comparison_needs_a_shared_column_from_one_machine(capsys: pytest.CaptureFixture[str]) -> None:
    for grids, words in (([_grid(mode="other")], "in common"), ([_grid(mode="other", host="b" * 12)], "in common"), ([_grid(host="b" * 12)], "cross-host")):
        Path("now").write_text(json.dumps(grids))
        assert main(["report", "--grid", "now", "--baseline", "base", "--diff"]) == 2 and words in capsys.readouterr().err
    save_baseline([_grid("blocked"), _grid(mode="other", host="b" * 12)], "old")  # an older version saved such a one
    assert main(["report", "--grid", "g", "--baseline", "old", "--diff"]) == 0
