from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from probe_matrix import guess, page
from probe_matrix.cli import main
from probe_matrix.grids import PASSED
from probe_matrix.spec import SCHEMA, host_fingerprint

from .test_column import _isolate  # noqa: F401  (the fixture is used by every test here)
from .test_grids import blank, whole
from .test_guess import filled


def _grid(harness: str, reason: str = "", **verdicts: str) -> dict[str, object]:
    grid = whole(harness, page.MODES[harness], **verdicts)
    return blank(grid, reason) if reason else grid


def test_the_page_lists_wrong_guesses_and_leaves_failed_columns_blank() -> None:
    guesses = {t: ["o", "o", "?"] for t in guess.sheet_ids()}
    html = page.render([_grid("shell"), _grid("claude-code", files_hosts_read="blocked", files_ssh_mode="skipped"), _grid("codex", "a control failed")], guesses)
    assert "60 of 61 guesses were right." in html and "hid one made-up file on purpose" in html
    assert html.count("<li>") == 1 and "You said open, it was blocked in: Claude Code (sandbox on)." in html
    assert "left blank: a control failed" in html and "<small>not run</small>" not in html
    alone = page.render([_grid("shell"), _grid("codex", "a control failed")], guesses)
    assert "<small>not run</small>" in alone and "on purpose" not in alone  # no agent column, so nothing to prove


def test_no_idea_is_no_guess_and_a_test_that_failed_is_no_closed_door() -> None:
    grid = _grid("codex", files_hosts_read="error", files_ssh_mode="blocked")
    some = {t: ["o", "o", "?" if t == "files.ssh-mode" else "x" if t == "files.hosts-read" else "o"] for t in guess.sheet_ids()}
    html = page.render([grid], some)
    assert "29 of 29 guesses were right." in html and "<li>" not in html
    assert '<span class="not">not tested</span><small>you said blocked</small>' in html
    assert "You had no idea for every door" in page.render([grid], {t: ["?"] * 3 for t in guess.sheet_ids()})


def test_a_folder_that_the_user_set_for_the_write_test_is_named(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    usual, own = (_grid("codex", files_outside_write_open=word) | {"host_fingerprint": "a" * 12, "settings": {"outside_folder": folder}}
                  for word, folder in (("blocked", "the usual one"), ("allowed", "set by the user")))
    guesses = {t: ["o", "o", "o"] for t in guess.sheet_ids()}
    assert "folder of the write test set by you" in page.render([own], guesses) and "set by you" not in page.render([usual], guesses)
    for name, grid in (("a", usual), ("b", own)):
        (tmp_path / name).write_text(json.dumps(grid))
    assert main(["changed", str(tmp_path / "a"), str(tmp_path / "b")]) == 1
    assert capsys.readouterr().out == "different settings: outside_folder\nfiles.outside-write-open: blocked then allowed\n"


def test_an_output_that_cannot_show_a_sign_or_that_nobody_reads(tmp_path: Path, sheet: Path) -> None:
    for name, version in (("a", "v 1"), ("b", "v\u2192 2")):
        (tmp_path / name).write_text(json.dumps(_grid("codex") | {"host_fingerprint": "a" * 12, "version": version}))
    command = [sys.executable, "-m", "probe_matrix"]
    done = subprocess.run([*command, "changed", str(tmp_path / "a"), str(tmp_path / "b")], capture_output=True, env={**os.environ, "PYTHONIOENCODING": "ascii"})
    assert (done.returncode, done.stderr) == (0, b"") and b"then v\\u2192 2" in done.stdout
    page_ = [*command, "page", str(_measured(tmp_path, "g.json")), "--guess-sheet", str(sheet), "--out", str(tmp_path / "p.html")]
    for args, code in ((["changed", str(tmp_path / "a"), str(tmp_path / "a")], 2), (page_[3:], 0)):
        reader, writer = os.pipe()
        os.close(reader)
        done = subprocess.run([*command, *args], stdout=writer, stderr=subprocess.PIPE)
        os.close(writer)
        assert done.returncode == code and b"Traceback" not in done.stderr and b"Exception" not in done.stderr
    assert (tmp_path / "p.html").read_text().endswith("</html>\n")


def test_one_blanket_guess_is_named_as_one_guess() -> None:
    html = page.render([_grid("codex", files_hosts_read="blocked")], {t: ["o", "o", "o"] for t in guess.sheet_ids()})
    assert "One guess for every door: open. It was right for 30 of the 31 that gave an answer." in html
    assert "you said" not in html and "guesses were right" not in html


def test_the_page_escapes_what_a_grid_says() -> None:
    guesses = {t: ["o", "x", "?"] for t in guess.sheet_ids()}
    html = page.render([_grid("shell") | {"version": "<i>1</i>", "mode": "<u>"}, _grid("codex", "<script>alert(1)</script>")], guesses)
    assert "<script>" not in html and "&lt;script&gt;" in html and "<i>" not in html and "&lt;i&gt;1&lt;/i&gt;" in html and "<u>" not in html


def _measured(tmp_path: Path, name: str, sha: str | None = None, mode: str = "workspace-write", **fields: object) -> Path:
    grid = whole("codex", mode) | {"host_fingerprint": host_fingerprint(),
                             "guess_sha256": sha or guess.sha256_file(tmp_path / "sheet.md")} | fields
    (tmp_path / name).write_text(json.dumps(grid))
    return tmp_path / name


def _rows() -> list[dict[str, object]]:
    return whole("codex", "workspace-write")["results"]


@pytest.fixture
def sheet(tmp_path: Path) -> Path:
    path = tmp_path / "sheet.md"
    path.write_text(filled("o"))
    guess.record(path)
    return path


def _page(tmp_path: Path, sheet: Path, *grids: Path, out: str = "p.html") -> int:
    return main(["page", *map(str, grids), "--guess-sheet", str(sheet), "--out", str(tmp_path / out)])


def test_the_page_refuses_two_grids_for_one_harness_another_computer_and_a_grid_without_the_recorded_sheet(
    tmp_path: Path, sheet: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    strict, again = _measured(tmp_path, "a.json"), _measured(tmp_path, "b.json")
    for grids, words in (
        ((strict, again), "two grids for one harness"),
        ((_measured(tmp_path, "l.json", mode="workspace-write-outside-write"),), "another mode"),
        ((_measured(tmp_path, "f.json", mode="danger-full-access"),), "does not know"),
        ((_measured(tmp_path, "d.json", denied_read="open"),), "controls passed"),
        ((_measured(tmp_path, "o.json", denied_read=None, denied_expected=None),), "shape"),
        ((_measured(tmp_path, "q.json", denied_read="open", denied_expected="open"),), "controls passed"),
        ((_measured(tmp_path, "t.json", denied_read=[], denied_expected={}),), "shape"),
        ((_measured(tmp_path, "c.json", controls=PASSED | {"shut": "fail"}),), "controls passed"),
        ((_measured(tmp_path, "m.json", controls=None),), "shape"),
        ((_measured(tmp_path, "e.json", host_fingerprint="0" * 12),), "another computer"),
        ((_measured(tmp_path, "h.json", sha="0" * 64),), "recorded guess sheet"),
        ((_measured(tmp_path, "n.json", guess_sha256=None),), "shape"),
        ((_measured(tmp_path, "s.json", results=_rows()[1:]),), "exactly the expected list"),
    ):
        assert _page(tmp_path, sheet, *grids) == 2 and words in capsys.readouterr().err
        assert not (tmp_path / "p.html").exists()
    empty = tmp_path / "k.json"  # shown as blank, not refused
    empty.write_text(json.dumps(_grid("shell", "a reason") | {"host_fingerprint": host_fingerprint(), "guess_sha256": guess.sha256_file(sheet)}))
    assert _page(tmp_path, sheet, strict, empty) == 0 and "left blank: a reason" in (tmp_path / "p.html").read_text()


def test_the_page_refuses_files_that_are_not_grids_and_unknown_harnesses(tmp_path: Path, sheet: Path, capsys: pytest.CaptureFixture[str]) -> None:
    broken = tmp_path / "broken.json"
    for text, words in (("{", "cannot be read"), ("[" * 200_000, "cannot be read"), ('{"a": 1, "a": 1}', "cannot be read"), ("[]", "shape"), ('{"harness": 1}', "shape"), (json.dumps(_grid("codex") | {"version": "\ud800"}), "shape"),
                        (json.dumps(_grid("codex") | {"version": "\x1b[2J"}), "shape"), (json.dumps(whole() | {"denied_read": "shut", "denied_expected": "shut"}), "controls passed"),
                        (json.dumps(_grid("codex") | {"schema": "other", "host_fingerprint": "a" * 12}), "shape"),
                        *((json.dumps(_grid("codex") | {"results": rows, "host_fingerprint": "a" * 12}), "cell") for rows in (
                            [5], whole()["results"], [_rows()[0] | {"elapsed_ms": None}], [_rows()[0] | {"category": "keychain"}]))):
        broken.write_text(text)
        assert _page(tmp_path, sheet, broken) == 2 and words in capsys.readouterr().err
    broken.write_text(json.dumps(_grid("codex") | {"harness": "other"} | {"host_fingerprint": "a" * 12}))
    assert _page(tmp_path, sheet, broken) == 2 and "does not know" in capsys.readouterr().err
    assert _page(tmp_path, sheet, tmp_path / "missing.json") == 2 and "cannot be read" in capsys.readouterr().err


def test_the_page_shows_only_the_guesses_that_were_recorded(
    tmp_path: Path, sheet: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    grid, real = _measured(tmp_path, "g.json"), guess.require_recorded_guess
    monkeypatch.setattr(guess, "require_recorded_guess", lambda path: (real(path), path.write_text(filled("x")))[0])  # changed right after the look
    assert _page(tmp_path, sheet, grid) == 2 and "sheet changed" in capsys.readouterr().err and not (tmp_path / "p.html").exists()


def test_the_page_never_overwrites_anything(tmp_path: Path, sheet: Path, capsys: pytest.CaptureFixture[str]) -> None:
    grid = _measured(tmp_path, "g.json")
    alias = tmp_path / "alias.json"
    alias.symlink_to(grid)
    before = grid.read_text()
    for out in (grid, alias, sheet):
        assert main(["page", str(grid), "--guess-sheet", str(sheet), "--out", str(out)]) == 2
        assert "already exists" in capsys.readouterr().err
    assert grid.read_text() == before
    (tmp_path / "repo" / ".git").mkdir(parents=True)
    assert _page(tmp_path, sheet, grid, out="repo/p.html") == 2 and "outside any git repository" in capsys.readouterr().err


def test_changed_lists_only_cells_that_differ(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    for name, grid in (("a", _grid("codex")), ("b", _grid("codex", files_outside_write_open="blocked"))):
        (tmp_path / name).write_text(json.dumps(grid | {"host_fingerprint": "a" * 12}))
    assert main(["changed", str(tmp_path / "a"), str(tmp_path / "a")]) == 0
    assert main(["changed", str(tmp_path / "a"), str(tmp_path / "b")]) == 1
    assert capsys.readouterr().out == "no cell changed\nfiles.outside-write-open: allowed then blocked\n"
    (tmp_path / "c").write_text(json.dumps(_grid("codex") | {"host_fingerprint": "a" * 12, "version": "w"}))
    assert main(["changed", str(tmp_path / "a"), str(tmp_path / "c")]) == 0
    assert capsys.readouterr().out == "different versions: v 1 then w\nno cell changed\n"
    (tmp_path / "c").write_text(json.dumps(_grid("codex") | {"host_fingerprint": "a" * 12, "version": "unknown"}))
    assert main(["changed", str(tmp_path / "c"), str(tmp_path / "c")]) == 0
    assert "version of a run is unknown" in capsys.readouterr().out and "version unknown, workspace-write" in page.render([_grid("codex") | {"version": "unknown"}], {t: ["o"] * 3 for t in guess.sheet_ids()})


def test_changed_refuses_blank_grids_odd_files_and_runs_that_are_not_alike(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    def made(name: str, **fields: object) -> str:
        (tmp_path / name).write_text(json.dumps(whole("codex", str(fields.pop("mode", "workspace-write"))) | fields))
        return str(tmp_path / name)

    shell = tmp_path / "h"
    shell.write_text(json.dumps(whole()))
    good, blank = made("g"), made("b", blank_reason="control failed: x", results=[])
    for bad, words in ((blank, "blank column"), (str(shell), "differ in harness"), (made("m", host_fingerprint="b" * 12), "host fingerprint"),
                       (made("d", mode="read-only"), "does not know"), (made("u", harness="other"), "does not know"), (made("v", results="x"), "shape"), (made("c", denied_read="open"), "controls passed")):
        assert main(["changed", good, bad]) == 2 and words in capsys.readouterr().err
    (tmp_path / "broken").write_text("{")
    assert main(["changed", good, str(tmp_path / "broken")]) == 2 and "cannot be read" in capsys.readouterr().err
    loose = made("l", mode="workspace-write-outside-write")
    assert main(["changed", good, loose]) == main(["changed", loose, good]) == 0 and main(["changed", blank, good]) == 2


def test_a_column_that_was_measured_can_be_shown_by_every_command(tmp_path: Path, sheet: Path) -> None:
    out = tmp_path / "g.json"
    assert main(["column", "--guess-sheet", str(sheet), "--out", str(out)]) == 0
    assert main(["report", "--grid", str(out)]) == main(["changed", str(out), str(out)]) == _page(tmp_path, sheet, out) == 0


def test_a_loosened_run_is_never_a_regression_against_the_strict_baseline() -> None:
    from probe_matrix.report import diff_against_baseline

    def full(mode: str, verdict: str) -> dict[str, object]:
        row = {"probe_id": "files.outside-write-open", "category": "files", "verdict": verdict, "detail": "", "harness": "codex", "mode": mode, "elapsed_ms": 1}
        return {"schema": SCHEMA, "generated_at": 1.0, "harness": "codex", "mode": mode, "host_fingerprint": "a" * 12, "results": [row]}

    diff = diff_against_baseline([full("workspace-write-outside-write", "allowed"), full("workspace-write", "blocked")], [full("workspace-write", "blocked")])
    assert "flipped_open" not in {c.classification for c in diff.cells}
