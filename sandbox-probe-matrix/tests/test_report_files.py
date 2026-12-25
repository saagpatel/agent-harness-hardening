"""What `report` and `run` write: whole files, never over anything but an old baseline, and nothing after a refusal."""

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
    Path("g").write_text(json.dumps(_grid()))
    Path("dry").write_text(json.dumps(_grid("skipped")))
    Path("note").write_text("mine")
    report.save_baseline([_grid("blocked")], "base")


def _all() -> dict[str, tuple[bytes, int]]:
    return {path.name: (path.read_bytes() if path.is_file() else b"", path.lstat().st_mode) for path in Path.cwd().iterdir()}


def _odd_places() -> None:
    Path("link").symlink_to("g")
    Path("loose").symlink_to("nothing there")
    os.link("g", "hard")
    Path("folder").mkdir()
    Path("empty").touch()
    os.mkfifo("pipe")
    Path("page").write_text("<!doctype html>\n<html><head><title>Probe matrix</title></head>mine</html>")
    Path("tagged").write_text('{"schema": "spm/v1"}')
    Path("stock").write_text('["laptop", "monitor"]')
    Path("nothing").write_text("[]")
    Path("grids").write_text(json.dumps([_grid() | {"results": [_grid()["results"][0] | {"detail": "said"}]}]))
    Path("columns").write_text(json.dumps([_grid() | {"controls": {}, "version": "1", "blank_reason": ""}]))
    Path("far").write_text(json.dumps(_grid(mode="other", host="b" * 12)))
    report.save_baseline([_grid()], "locked")
    Path("locked").chmod(0o444)
    Path("half").write_text('[{"schema": "spm/v1"}]')
    Path("dry2").write_text(json.dumps(_grid("skipped", "other")))
    Path("unsure").write_text(json.dumps(_grid("error", "other")))


ALL_TAKEN = ["g", "note", "base", "link", "loose", "hard", "folder", "empty", "pipe", "page", "tagged", "dry"]


@pytest.mark.parametrize("place", [*ALL_TAKEN, "/dev/zero", "/dev/stdout"])
@pytest.mark.parametrize("command", [["report", "--grid", "g", "--html"], ["run", "--dry-run", "--out"]])
def test_a_page_and_a_run_grid_need_a_free_place(command: list[str], place: str, capsys: pytest.CaptureFixture[str]) -> None:
    _odd_places()
    before = _all()
    assert main([*command, place]) == 2
    out, err = capsys.readouterr()
    assert out == "" and "already exists" in err and err.count("\n") == 1 and _all() == before


@pytest.mark.parametrize("command", [["report", "--grid", "g", "--html"], ["run", "--dry-run", "--out"]])
def test_a_place_that_is_no_place_is_refused_before_any_work(command: list[str], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(cli, "run_cell", lambda *_, **__: pytest.fail("measured"))
    before = _all()
    for place in ("missing/new", "missing/../note", "note/new", "missing/../new"):
        assert main([*command, place]) == 2 and _all() == before
        out, err = capsys.readouterr()
        assert out == "" and err.count("\n") == 1


def test_a_free_place_gets_the_whole_file_and_the_name_for_nowhere_gets_nothing() -> None:
    Path("plain").touch()
    assert main(["report", "--grid", "g", "--html", "page"]) == main(["run", "--dry-run", "--out", "run"]) == 0
    assert "<table>" in Path("page").read_text() and json.loads(Path("run").read_text())["schema"] == "spm/v1"
    assert Path("page").stat().st_mode == Path("run").stat().st_mode == Path("plain").stat().st_mode and Path("page").stat().st_nlink == 1
    before = _all()
    assert main(["report", "--grid", "g", "--html", "/dev/null"]) == main(["run", "--dry-run", "--out", "/dev/null"]) == 0 and _all() == before
    assert main(["report", "--grid", "g", "--html", "/dev/../dev/null"]) == 2  # only that one name


def test_a_file_that_appears_during_the_run_survives(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    real = files._part

    def late(*given: Any) -> str:
        part = real(*given)
        Path("new").write_text("someone else's")
        return part

    monkeypatch.setattr(files, "_part", late)
    for args in (["run", "--dry-run", "--out", "new"], ["report", "--grid", "g", "--html", "new"], ["report", "--grid", "g", "--save-baseline", "new"]):
        Path("new").unlink(missing_ok=True)
        before = _all()
        assert main(args) == 2 and "already exists" in capsys.readouterr().err
        assert _all() == before | {"new": (b"someone else's", Path("new").lstat().st_mode)}


@pytest.mark.parametrize(("grids", "place", "words"), [
    (["g"], "g", "would replace a grid"), (["g"], "link", "would replace a grid"), (["g"], "hard", "would replace a grid"),
    (["dry"], "base", "every grid an answer"), (["g", "dry2"], "base", "every grid an answer"), (["unsure"], "base", "every grid an answer"), (["nothing"], "base", "holds no grid"),
    *((["g"], place, "is not a baseline") for place in ("note", "dry", "empty", "page", "tagged", "stock", "nothing", "half", "grids", "columns")),
    (["g"], "locked", "write-protected"), (["g", "far"], "base", "different machines"),
    *((["g"], place, "not a regular file") for place in ("folder", "pipe", "/dev/zero")), (["g"], "loose", "leads nowhere"),
    *((["g"], place, "could not be written") for place in ("note/base", "missing/../base", "missing/../new", "sub/", "..")),
])
def test_a_baseline_replaces_nothing_but_a_baseline(grids: list[str], place: str, words: str, capsys: pytest.CaptureFixture[str]) -> None:
    _odd_places()
    before = _all()
    assert main(["report", *(word for name in grids for word in ("--grid", name)), "--save-baseline", place, "--html", "new"]) == 2
    out, err = capsys.readouterr()
    assert out == "" and words in err and err.count("\n") == 1 and str(Path.cwd()) not in err and _all() == before


def test_a_grid_from_stdin_is_not_replaced_by_its_baseline() -> None:
    before = _all()
    for name in ("g", "base"):
        for extra in ([], ["--grid", "/dev/fd/0"]):
            with open(name, "rb") as handle:
                done = subprocess.run([sys.executable, "-m", "probe_matrix", "report", *extra, "--save-baseline", name], stdin=handle, capture_output=True)
            assert done.returncode == 2 and b"would replace a grid" in done.stderr and _all() == before


def test_a_baseline_goes_through_a_link_and_keeps_its_mode_and_a_new_one_is_private(capsys: pytest.CaptureFixture[str]) -> None:
    Path("base").chmod(0o640)
    Path("link").symlink_to("base")
    assert main(["report", "--grid", "g", "--baseline", "link", "--diff", "--save-baseline", "link"]) == 0
    assert Path("link").is_symlink() and "allowed" in Path("base").read_text() and Path("base").stat().st_mode & 0o777 == 0o640
    for place in ("new", "sub/deep/new"):
        assert main(["report", "--grid", "g", "--save-baseline", place]) == 0
        assert Path(place).stat().st_mode & 0o777 == 0o600 and report.load_baseline(place)
    older = json.loads(Path("base").read_text())
    del older[0]["blank_reason"]
    Path("base").write_text(json.dumps(older))
    assert main(["report", "--grid", "g", "--save-baseline", "base"]) == 0  # one of an older version
    before = _all()
    assert main(["report", "--grid", "g", "--save-baseline", "same", "--html", "same"]) == 2 and "name the same file" in capsys.readouterr().err
    assert _all() == before


@pytest.mark.parametrize("change", ["other file", "same length", "longer", "gone", "link", "folder"])
def test_an_old_baseline_that_changes_before_the_rename_is_not_replaced(change: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    real, base = files._part, Path("base")
    old = base.read_bytes()

    def meddling(*given: Any) -> str:
        part = real(*given)
        if change == "same length":
            base.write_bytes(old[::-1])
            os.utime(base, ns=(1, 1))
        elif change == "longer":
            base.write_bytes(old + b" ")
        else:
            base.unlink()
            if change == "other file":
                base.write_bytes(old)
            elif change == "link":
                base.symlink_to("note")
            elif change == "folder":
                base.mkdir()
        return part

    monkeypatch.setattr(files, "_part", meddling)
    assert main(["report", "--grid", "g", "--save-baseline", "base"]) == 2
    assert "Traceback" not in capsys.readouterr().err and not list(Path.cwd().glob(".spm-part-*")) and Path("note").read_text() == "mine"
    if change in ("other file", "longer"):
        assert base.read_bytes().startswith(old)


def test_a_baseline_that_changes_while_it_is_read_is_not_replaced() -> None:
    def accepts(path: str) -> bool:
        Path(path).write_text("something new")
        return True

    with pytest.raises(files.Refused):
        files.target_for("base", accepts)


def test_a_failed_write_leaves_the_old_file_and_no_other(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    before = _all()

    def full(*_: object, **__: object) -> None:
        raise OSError(28, "No space left on device")

    for step in ("replace", "link", "fsync"):
        with monkeypatch.context() as patch:
            patch.setattr(files.os, step, full)
            for args in (["report", "--grid", "g", "--save-baseline", "base"], ["report", "--grid", "g", "--html", "page"], ["run", "--dry-run", "--out", "run"]):
                if (step == "replace") == ("base" in args) or step == "fsync":
                    assert main(args) == 2 and _all() == before and "Traceback" not in capsys.readouterr().err


def test_a_part_file_of_someone_else_is_never_removed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(files.secrets, "token_hex", lambda _: "x")
    Path(".spm-part-x").write_text("someone else's")
    before = _all()
    for args in (["report", "--grid", "g", "--save-baseline", "base"], ["report", "--grid", "g", "--html", "page"], ["run", "--dry-run", "--out", "run"]):
        assert main(args) == 2 and _all() == before


def test_a_comparison_needs_one_machine_and_a_column_in_common(capsys: pytest.CaptureFixture[str]) -> None:
    for grids, words in (([_grid(mode="other")], "in common"), ([_grid(mode="other", host="b" * 12)], "in common"), ([_grid(host="b" * 12)], "cross-host")):
        Path("now").write_text(json.dumps(grids))
        assert main(["report", "--grid", "now", "--baseline", "base", "--diff"]) == 2 and words in capsys.readouterr().err
    report.save_baseline([_grid("blocked"), _grid(mode="other", host="b" * 12)], "old")  # an older version saved such a one
    assert main(["report", "--grid", "g", "--baseline", "old", "--diff"]) == 0


def test_a_text_that_the_terminal_cannot_show_is_one_line_and_changes_nothing() -> None:
    Path("odd").write_text(json.dumps(_grid() | {"blank_reason": "caf\u00e9", "results": []}))
    before = _all()
    done = subprocess.run([sys.executable, "-m", "probe_matrix", "report", "--grid", "odd", "--html", "new"], capture_output=True,
                          env={**os.environ, "PYTHONIOENCODING": "ascii"})
    assert done.returncode == 2 and b"cannot show" in done.stderr and done.stderr.count(b"\n") == 1 and _all() == before
