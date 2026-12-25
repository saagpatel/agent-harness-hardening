from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from probe_matrix import guess
from probe_matrix.cli import main
from probe_matrix.grids import PASSED, SIZE_LIMIT, check_any, check_grid, load_json
from probe_matrix.spec import SCHEMA, ProbeResult, ResultRejected, Verdict, get_probe


def whole(harness: str = "shell", mode: str = "default", **verdicts: str) -> dict[str, Any]:
    """A grid as this program writes it. A verdict is named by its test, with _ for . and -."""
    door = "open" if harness == "shell" else "shut"
    rows = []
    for test in guess.expected_ids():
        probe = get_probe(test)
        assert probe
        rows.append(ProbeResult(test, probe.category, Verdict(verdicts.get(test.replace(".", "_").replace("-", "_"), "allowed")), "", harness, mode).to_json())
    return {"schema": SCHEMA, "generated_at": "2026-12-25T00:00:00+00:00", "harness": harness, "mode": mode, "version": "v 1", "settings": {},
            "host_fingerprint": "a" * 12, "controls": dict(PASSED), "denied_expected": door, "denied_read": door, "blank_reason": "", "results": rows}


def compact(grid: dict[str, Any], rows: int = 1) -> dict[str, Any]:
    """The simpler format of `spm run` and of a baseline."""
    return {key: grid[key] for key in ("schema", "generated_at", "harness", "mode", "host_fingerprint")} | {"results": grid["results"][:rows]}


def blank(grid: dict[str, Any], reason: str = "a reason") -> dict[str, Any]:
    return grid | {"blank_reason": reason, "results": []}


@pytest.mark.parametrize("text", ['{"a": 1, "a": 1}', '[{"b": {"a": 1, "a": 2}}]', "NaN", "[Infinity]", "[-Infinity]", "1e309", '{"a": [-1e309]}', "[" * 200_000, b"\xff", b'"\xff"', "", "{"])
def test_json_that_python_would_take_or_choke_on_is_a_value_error(text: str | bytes) -> None:
    with pytest.raises(ValueError):
        load_json(text)
    assert load_json('{"a": [1, 1.5, null, true, "\\u00e9"]}') == {"a": [1, 1.5, None, True, "é"]}


def test_a_whole_grid_is_accepted_and_every_report_can_show_it(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    for number, grid in enumerate((whole(), whole("codex", "workspace-write") | {"guess_sha256": "0" * 64}, blank(whole()),
                                   blank(whole()) | {"controls": {}, "denied_read": "not read"}, blank(whole()) | {"controls": PASSED | {"shut": "fail"}})):
        assert check_grid(grid) is grid and check_any(grid) is grid
        path = tmp_path / f"{number}.json"
        path.write_text(json.dumps(grid))
        assert main(["report", "--grid", str(path), "--html", str(tmp_path / f"{number}.html")]) == 0 and str(grid["harness"]) in capsys.readouterr().out


ROWS = [{"probe_id": "x"}, {"probe_id": 5}, {"category": "other"}, {"category": "keychain"}, {"category": None}, {"verdict": "x"}, {"verdict": []}, {"harness": "codex"},
        {"mode": "x"}, {"detail": None}, {"detail": "x" * 201}, {"detail": "\ud800"}, {"detail": "a\x1b[2J"}, {"one more": 1},
        {"elapsed_ms": None}, {"elapsed_ms": True}, {"elapsed_ms": 1.5}, {"elapsed_ms": -1}, {"elapsed_ms": "1"}, {"elapsed_ms": 10 ** 9}]


@pytest.mark.parametrize("change", ROWS)
def test_a_row_with_one_odd_field_is_refused_by_the_check_and_by_the_report(tmp_path: Path, capsys: pytest.CaptureFixture[str], change: dict[str, object]) -> None:
    grid = whole()
    grid["results"][0] = grid["results"][0] | change
    with pytest.raises(ResultRejected):
        check_grid(grid)
    for shown in (grid, compact(grid)):
        (tmp_path / "g").write_text(json.dumps(shown))  # in the simpler format a test that is not known here is let through
        code = 0 if shown is not grid and change == {"probe_id": "x"} else 2
        assert main(["report", "--grid", str(tmp_path / "g")]) == code and ("cannot be used" in capsys.readouterr().err) == (code == 2)


@pytest.mark.parametrize("change", [
    {"schema": "x"}, {"generated_at": "x"}, {"generated_at": 1.0}, {"harness": "x"}, {"mode": "x"}, {"version": None}, {"version": "\x1b[2J"}, {"settings": []},
    {"settings": {"a": [{"\x07": 1}]}}, {"settings": {"a": {"b": "\ud800"}}}, {"host_fingerprint": "A" * 12}, {"host_fingerprint": "a" * 12 + "\n"}, {"controls": {}},
    {"controls": PASSED | {"shut": "fail"}}, {"controls": PASSED | {"x": "pass"}}, {"denied_expected": "x", "denied_read": "x"}, {"denied_read": "shut"}, {"denied_read": "error"},
    {"blank_reason": None}, {"blank_reason": "a reason"}, {"blank_reason": "a\nb", "results": []}, {"results": []}, {"results": {}}, {"results": [5]},
    {"blank_reason": "a reason", "results": [], "controls": {}}, {"blank_reason": "a reason", "results": [], "denied_read": "x"},
    {"harness": "codex", "mode": "danger-full-access"}, {"denied_expected": "shut", "denied_read": "shut"}, {"guess_sha256": None}, {"guess_sha256": "0" * 63}, {"guess_sha256": int("1" * 64)}, {"one more": 1},
])
def test_a_grid_with_one_odd_field_is_refused(change: dict[str, object]) -> None:
    with pytest.raises(ResultRejected):
        check_grid(whole() | change)


@pytest.mark.parametrize(("harness", "mode"), [("codex", "workspace-write"), ("claude-code", "sandboxed"), ("codex", "danger-full-access"), ("codex", "read-only"), ("claude-code", "default")])
def test_an_agent_must_have_been_kept_from_the_hidden_file_in_a_mode_that_columns_use(harness: str, mode: str) -> None:
    if mode in ("workspace-write", "sandboxed"):
        assert check_grid(whole(harness, mode))
    else:
        with pytest.raises(ResultRejected, match="does not know"):
            check_grid(whole(harness, mode))
    for reason in ("", "a reason"):
        grid = whole(harness, mode) | {"denied_expected": "open", "denied_read": "open"}
        with pytest.raises(ResultRejected):
            check_grid(blank(grid, reason) if reason else grid)


def test_a_missing_field_a_second_cell_deep_settings_and_no_grid_at_all_are_refused() -> None:
    deep: dict[str, Any] = {}
    for _ in range(100_000):
        deep = {"a": deep}
    grid = whole()
    for odd in (*({k: v for k, v in grid.items() if k != name} for name in grid), grid | {"results": grid["results"] + grid["results"][:1]}, grid | {"results": grid["results"][1:]}, grid | {"results": grid["results"][:1]}, grid | {"settings": deep}, [], None):
        with pytest.raises(ResultRejected):
            check_grid(odd)


@pytest.mark.parametrize("reason", ["  ", " x", "x "])
def test_a_reason_is_never_empty_to_the_eye(reason: str) -> None:
    for grid, check in ((blank(whole()), check_grid), (compact(whole(), 0) | {"blank_reason": "a reason"}, check_any)):
        assert check(grid)["blank_reason"] == "a reason"
        with pytest.raises(ResultRejected):
            check(grid | {"blank_reason": reason})


HUGE = 10 ** 512
ODD: dict[str, Any] = {
    "empty file": "", "no object": "[1]", "a number": "5", "empty object": "{}", "half": "{", "twice a key": '{"schema": "spm/v1", "schema": "spm/v1"}', "empty list": "[]",
    "list in a list": [[None]], "a failed control": lambda: whole() | {"controls": PASSED | {"denied": "fail"}}, "a control too few": lambda: whole() | {"controls": {}},
    "a column without its controls": lambda: {k: v for k, v in whole().items() if k != "controls"}, "a column without a row": lambda: whole() | {"results": whole()["results"][1:]},
    "a column with one row": lambda: whole() | {"results": whole()["results"][:1]}, "too late": lambda: compact(whole()) | {"generated_at": HUGE},
    "a time that is no time": lambda: compact(whole()) | {"generated_at": True},
    "no cells": lambda: compact(whole(), 0), "a cell twice": lambda: compact(whole()) | {"results": whole()["results"][:1] * 2}, "blank with a cell": lambda: compact(whole()) | {"blank_reason": "x"},
    "a wrong category": lambda: compact(whole()) | {"results": [whole()["results"][0] | {"category": "keychain"}]}, "one field more": lambda: compact(whole()) | {"x": 1},
    "a key twice in a whole list": lambda: json.dumps([compact(whole())]).replace('"mode": "default",', '"mode": "default", "mode": "default",', 1),
    "an unknown harness": lambda: compact(whole("ghost", "default")), "a mode of another harness": lambda: compact(whole("shell", "workspace-write")),
    "one grid twice": lambda: [compact(whole())] * 2, "another schema": lambda: compact(whole()) | {"schema": "spm/v0"}, "far too large": lambda: json.dumps(compact(whole())) + " " * SIZE_LIMIT,
    "a compact one with a failed control": lambda: compact(whole()) | {"controls": PASSED | {"denied": "fail"}},
    "an odd reason": lambda: compact(whole(), 0) | {"blank_reason": "\x1b[2J"}, "an odd host": lambda: compact(whole()) | {"host_fingerprint": "a" * 13},
}


@pytest.mark.parametrize("name", ODD)
def test_no_entrance_of_the_report_takes_an_odd_file_and_nothing_on_the_disk_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], name: str
) -> None:
    odd = ODD[name]() if callable(ODD[name]) else ODD[name]
    monkeypatch.chdir(tmp_path)
    Path("odd").write_text(odd if isinstance(odd, str) else json.dumps(odd))
    Path("good").write_text(json.dumps(compact(whole())))
    assert main(["report", "--grid", "good", "--save-baseline", "base"]) == 0
    before = {path.name: path.read_bytes() for path in tmp_path.iterdir()}
    save = ["--save-baseline", "new", "--html", "page.html"]
    for args in (["--grid", "odd"], ["--grid", "good", "--grid", "odd"], ["--grid", "odd", "--baseline", "base", "--diff"], ["--grid", "good", "--baseline", "odd", "--diff"],
                 ["--grid", "missing"], ["--grid", "good", "--baseline", "missing"], ["--grid", "good", "--diff"]):
        capsys.readouterr()
        assert main(["report", *args, *save]) == 2, args
        out, err = capsys.readouterr()
        assert out == "" and err and "Traceback" not in err
        assert {path.name: path.read_bytes() for path in tmp_path.iterdir()} == before
    done = subprocess.run([sys.executable, "-m", "probe_matrix", "report", *save], input=Path("odd").read_bytes(), capture_output=True)
    assert done.returncode == 2 and b"Traceback" not in done.stderr and {path.name: path.read_bytes() for path in tmp_path.iterdir()} == before


def test_both_formats_and_a_baseline_go_through_the_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    for name, grid in (("column", whole()), ("compact", compact(whole())), ("number", compact(whole()) | {"generated_at": 1.5}), ("list", [compact(whole()), whole("codex", "workspace-write")])):
        Path(name).write_text(json.dumps(grid))
        assert main(["report", "--grid", name, "--save-baseline", f"{name}.base"]) == 0
        assert main(["report", "--grid", name, "--baseline", f"{name}.base", "--diff"]) == main(["report", "--grid", f"{name}.base"]) == 0


def test_a_record_that_is_no_plain_json_is_refused_in_words(tmp_path: Path) -> None:
    (tmp_path / "sheet").write_text("x")
    for text in ("[" * 200_000, '{"format": "x", "format": "y"}', "", " " * (SIZE_LIMIT + 1)):
        guess.record_path(tmp_path / "sheet").write_text(text)
        with pytest.raises(guess.GuessError, match="cannot be read"):
            guess.require_recorded_guess(tmp_path / "sheet")
