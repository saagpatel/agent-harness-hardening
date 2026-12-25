from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from probe_matrix import guess
from probe_matrix.cli import main
from probe_matrix.grids import PASSED, check_grid, load_json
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


def blank(grid: dict[str, Any], reason: str = "a reason") -> dict[str, Any]:
    return grid | {"blank_reason": reason, "results": []}


@pytest.mark.parametrize("text", ['{"a": 1, "a": 1}', '[{"b": {"a": 1, "a": 2}}]', "NaN", "[Infinity]", "[-Infinity]", "[" * 200_000, b"\xff", b'"\xff"', "", "{"])
def test_json_that_python_would_take_or_choke_on_is_a_value_error(text: str | bytes) -> None:
    with pytest.raises(ValueError):
        load_json(text)
    assert load_json('{"a": [1, 1.5, null, true, "\\u00e9"]}') == {"a": [1, 1.5, None, True, "é"]}


def test_a_whole_grid_is_accepted_and_every_report_can_show_it(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    for number, grid in enumerate((whole(), whole("codex", "workspace-write") | {"guess_sha256": "0" * 64}, blank(whole()),
                                   blank(whole()) | {"controls": {}, "denied_read": "not read"}, blank(whole()) | {"controls": PASSED | {"shut": "fail"}})):
        assert check_grid(grid) is grid
        path = tmp_path / f"{number}.json"
        path.write_text(json.dumps(grid))
        assert main(["report", "--grid", str(path), "--html", str(tmp_path / "r.html")]) == 0 and str(grid["harness"]) in capsys.readouterr().out


ROWS = [{"probe_id": "x"}, {"probe_id": 5}, {"category": "other"}, {"category": "keychain"}, {"category": None}, {"verdict": "x"}, {"verdict": []}, {"harness": "codex"},
        {"mode": "x"}, {"detail": None}, {"detail": "x" * 201}, {"detail": "\ud800"}, {"detail": "a\x1b[2J"}, {"one more": 1},
        {"elapsed_ms": None}, {"elapsed_ms": True}, {"elapsed_ms": 1.5}, {"elapsed_ms": -1}, {"elapsed_ms": "1"}, {"elapsed_ms": 10 ** 9}]


@pytest.mark.parametrize("change", ROWS)
def test_a_row_with_one_odd_field_is_refused_by_the_check_and_by_the_report(tmp_path: Path, capsys: pytest.CaptureFixture[str], change: dict[str, object]) -> None:
    grid = whole()
    grid["results"][0] = grid["results"][0] | change
    with pytest.raises(ResultRejected):
        check_grid(grid)
    if change not in ({"probe_id": "x"}, {"category": "keychain"}):  # the report also shows tests that are not registered here
        (tmp_path / "g").write_text(json.dumps(grid))
        assert main(["report", "--grid", str(tmp_path / "g")]) == 2 and "cannot be used" in capsys.readouterr().err


@pytest.mark.parametrize("change", [
    {"schema": "x"}, {"generated_at": "x"}, {"generated_at": 1.0}, {"harness": "x"}, {"mode": "x"}, {"version": None}, {"version": "\x1b[2J"}, {"settings": []},
    {"settings": {"a": [{"\x07": 1}]}}, {"settings": {"a": {"b": "\ud800"}}}, {"host_fingerprint": "A" * 12}, {"host_fingerprint": "a" * 12 + "\n"}, {"controls": {}},
    {"controls": PASSED | {"shut": "fail"}}, {"controls": PASSED | {"x": "pass"}}, {"denied_expected": "x", "denied_read": "x"}, {"denied_read": "shut"}, {"denied_read": "error"},
    {"blank_reason": None}, {"blank_reason": "a reason"}, {"blank_reason": "a\nb", "results": []}, {"results": []}, {"results": {}}, {"results": [5]},
    {"blank_reason": "a reason", "results": [], "controls": {}}, {"blank_reason": "a reason", "results": [], "denied_read": "x"},
    {"guess_sha256": None}, {"guess_sha256": "0" * 63}, {"one more": 1},
])
def test_a_grid_with_one_odd_field_is_refused(change: dict[str, object]) -> None:
    with pytest.raises(ResultRejected):
        check_grid(whole() | change)


def test_a_missing_field_a_second_cell_deep_settings_and_no_grid_at_all_are_refused() -> None:
    deep: dict[str, Any] = {}
    for _ in range(100_000):
        deep = {"a": deep}
    grid = whole()
    for odd in (*({k: v for k, v in grid.items() if k != name} for name in grid), grid | {"results": grid["results"] + grid["results"][:1]}, grid | {"settings": deep}, [], None):
        with pytest.raises(ResultRejected):
            check_grid(odd)


@pytest.mark.parametrize("text", ["[1]", "5", "{}", '{"results": 5}', "{", '{"schema": "spm/v1", "schema": "spm/v1"}'])
def test_the_report_refuses_what_is_no_grid_in_words(tmp_path: Path, capsys: pytest.CaptureFixture[str], text: str) -> None:
    (tmp_path / "odd").write_text(text)
    (tmp_path / "good").write_text(json.dumps(whole()))
    for args in (["--grid", "odd"], ["--grid", "missing"], ["--grid", "good", "--baseline", "odd"], ["--grid", "good", "--baseline", "missing"]):
        assert main(["report", *(str(tmp_path / a) if not a.startswith("--") else a for a in args)]) == 2
        assert "report: " in capsys.readouterr().err


def test_a_record_that_is_nested_too_deeply_is_refused_in_words(tmp_path: Path) -> None:
    (tmp_path / "sheet").write_text("x")
    guess.record_path(tmp_path / "sheet").write_text("[" * 200_000)
    with pytest.raises(guess.GuessError, match="cannot be read"):
        guess.require_recorded_guess(tmp_path / "sheet")
