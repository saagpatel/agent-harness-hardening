"""What `report` and `run` write: whole files, only in places that are theirs, and nothing after a refusal."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from probe_matrix import files, report
from probe_matrix.cli import main


def _grid(verdict: str = "allowed", mode: str = "default", host: str = "a" * 12) -> dict[str, Any]:
    row = {"probe_id": "files.hosts-read", "category": "files", "verdict": verdict, "detail": "", "harness": "shell", "mode": mode, "elapsed_ms": 1}
    return {"schema": "spm/v1", "generated_at": 1.0, "harness": "shell", "mode": mode, "host_fingerprint": host, "results": [row]}


@pytest.fixture(autouse=True)
def _place(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    Path("g").write_text(json.dumps(_grid()))
    Path("dry").write_text(json.dumps(_grid("skipped")))
    Path("note").write_text("mine")
    report.save_baseline([_grid("blocked")], "base")


def _all() -> dict[str, tuple[bytes, int]]:
    return {path.name: (path.read_bytes() if path.is_file() else b"", path.lstat().st_mode) for path in Path.cwd().iterdir()}


@pytest.mark.parametrize(("args", "words"), [
    (["--grid", "g", "--save-baseline", "g"], "would replace a grid"), (["--grid", "g", "--save-baseline", "link"], "would replace a grid"),
    (["--grid", "g", "--save-baseline", "hard"], "would replace a grid"), (["--grid", "g", "--html", "link"], "aliases"),
    (["--grid", "g", "--save-baseline", "new", "--html", "new"], "aliases"), (["--grid", "dry", "--save-baseline", "base"], "without a single answer"),
    (["--grid", "g", "--grid", "dry2", "--save-baseline", "base"], "without a single answer"),
    (["--grid", "g", "--save-baseline", "note"], "not replacing"), (["--grid", "g", "--save-baseline", "dry"], "not replacing"), (["--grid", "g", "--html", "note"], "not replacing"),
    (["--grid", "g", "--save-baseline", "folder"], "could not be written"), (["--grid", "g", "--html", "folder"], "could not be written"),
    (["--grid", "g", "--html", "nowhere/page"], "could not be written"), (["--grid", "g", "--save-baseline", "note/base"], "could not be"),
])
def test_a_wrong_place_is_one_line_exit_two_and_changes_nothing(args: list[str], words: str, capsys: pytest.CaptureFixture[str]) -> None:
    Path("link").symlink_to("g")
    os.link("g", "hard")
    Path("folder").mkdir()
    Path("dry2").write_text(json.dumps(_grid("skipped", "other")))
    before = _all()
    assert main(["report", *args]) == 2
    err = capsys.readouterr().err
    assert words in err and err.count("\n") == 1 and str(Path.cwd()) not in err and _all() == before


def test_a_grid_from_stdin_is_not_replaced_by_its_baseline() -> None:
    before = _all()
    for name in ("g", "base"):
        with open(name, "rb") as handle:
            done = subprocess.run([sys.executable, "-m", "probe_matrix", "report", "--save-baseline", name], stdin=handle, capture_output=True)
        assert done.returncode == 2 and b"would replace a grid" in done.stderr and _all() == before


def test_a_baseline_goes_through_a_link_and_keeps_its_mode_and_a_new_one_gets_the_usual() -> None:
    Path("base").chmod(0o644)
    Path("link").symlink_to("base")
    assert main(["report", "--grid", "g", "--baseline", "link", "--diff", "--save-baseline", "link", "--html", "page"]) == 0
    assert Path("link").is_symlink() and "allowed" in Path("base").read_text() and Path("base").stat().st_mode & 0o777 == 0o644
    Path("plain").touch()
    assert main(["report", "--grid", "g", "--save-baseline", "sub/new", "--html", "page"]) == 0  # a page of ours is replaced
    assert Path("sub/new").stat().st_mode == Path("plain").stat().st_mode and "<table>" in Path("page").read_text()
    assert main(["report", "--grid", "g", "--html", "/dev/null"]) == 0


def test_a_write_that_fails_halfway_leaves_the_old_file_and_no_other(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    before = _all()

    def full(*_: object) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(files.os, "replace", full)
    for args in (["report", "--grid", "g", "--save-baseline", "base"], ["report", "--grid", "g", "--html", "page"], ["run", "--dry-run", "--out", "run"]):
        assert main(args) == 2 and _all() == before and "Traceback" not in capsys.readouterr().err


def test_run_replaces_its_own_grid_and_nothing_else(capsys: pytest.CaptureFixture[str]) -> None:
    Path("column").write_text(json.dumps(_grid() | {"controls": {}}))
    before = _all()
    for place in ("note", "base", "column"):
        assert main(["run", "--dry-run", "--out", place]) == 2 and "not replacing" in capsys.readouterr().err
    assert _all() == before
    assert main(["run", "--dry-run", "--out", "dry"]) == main(["run", "--dry-run", "--out", "new"]) == 0 and len(json.loads(Path("dry").read_text())["results"]) > 1


def test_a_comparison_needs_one_machine_and_a_column_in_common(capsys: pytest.CaptureFixture[str]) -> None:
    for grids, words in (([_grid(mode="other")], "in common"), ([_grid(mode="other", host="b" * 12)], "cross-host"), ([_grid(), _grid(mode="other", host="b" * 12)], "cross-host")):
        Path("now").write_text(json.dumps(grids))
        assert main(["report", "--grid", "now", "--baseline", "base", "--diff"]) == 2 and words in capsys.readouterr().err
