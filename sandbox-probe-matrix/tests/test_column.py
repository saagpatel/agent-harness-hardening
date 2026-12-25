from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from probe_matrix import attest, column, guess
from probe_matrix.cli import main
from probe_matrix.probes import register_all


@pytest.fixture(autouse=True)
def _isolate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.chdir(project)
    monkeypatch.setenv("SPM_OUTSIDE_DIR", str(tmp_path / "outside"))
    register_all()
    return tmp_path


def _filled(letter: str = "?") -> str:
    lines = []
    current = ""
    for text in guess.render_blank().splitlines():
        if text.startswith("- "):
            group = [r for h, r in guess.GROUPS if h == current][0]
            text = text.rstrip() + " " + letter * len(group)
        elif text.startswith("## "):
            current = text[3:]
        lines.append(text)
    return "\n".join(lines)


# ---- guess sheet --------------------------------------------------------------

def test_sheet_rows_are_exactly_the_real_tests() -> None:
    assert len(guess.sheet_ids()) == 31
    assert sorted(guess.sheet_ids()) == guess.expected_ids()


def test_blank_sheet_is_rejected_and_quick_lines_fill_it(tmp_path: Path) -> None:
    with pytest.raises(guess.GuessError, match="empty"):
        guess.validate(guess.render_blank())
    assert len(guess.validate(_filled("x"))) == 31


def test_table_cells_and_quick_lines_must_agree_and_be_valid() -> None:
    bad = _filled("x").replace("|  |  |  | <sub>files.workdir-read", "| o |  |  | <sub>files.workdir-read")
    with pytest.raises(guess.GuessError, match="disagree"):
        guess.validate(bad)
    with pytest.raises(guess.GuessError, match="only o, x or"):
        guess.validate(_filled("x").replace("|  |  |  | <sub>app.lookup", "| yes |  |  | <sub>app.lookup"))
    with pytest.raises(guess.GuessError, match="letters"):
        guess.validate(_filled("x").replace("- Codex: x", "- Codex: xx", 1))


def test_agent_columns_wait_for_a_recorded_hash(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sheet = tmp_path / "sheet.md"
    sheet.write_text(_filled("o"))
    with pytest.raises(guess.GuessError):
        guess.require_recorded_guess(sheet)
    assert main(["column", "--harness", "codex", "--mode", "workspace-write", "--guess-sheet", str(sheet)]) == 2
    guess.record(sheet)
    assert guess.require_recorded_guess(sheet) == guess.sha256_file(sheet)
    assert json.loads(guess.record_path(sheet).read_text())["recorded_at"]
    sheet.write_text(_filled("x"))  # edited after recording
    with pytest.raises(guess.GuessError, match="changed"):
        guess.require_recorded_guess(sheet)
    assert main(["column", "--harness", "claude-code", "--mode", "sandboxed"]) == 2


def test_init_refuses_to_overwrite_or_to_write_inside_a_repo(tmp_path: Path) -> None:
    out = tmp_path / "s.md"
    assert main(["guess", "init", "--out", str(out)]) == 0
    assert main(["guess", "init", "--out", str(out)]) == 1
    (tmp_path / "repo" / ".git").mkdir(parents=True)
    assert main(["guess", "init", "--out", str(tmp_path / "repo" / "s.md")]) == 1


# ---- controls -----------------------------------------------------------------

def test_controls_pass_for_a_plain_shell_and_blank_the_column_when_wrong(tmp_path: Path) -> None:
    fx = column.Fixtures(str(tmp_path / "project"))
    try:
        manifest = json.loads(fx.manifest.read_text())
        controls = column.run_controls(manifest)
        assert controls == {"open": "pass", "shut": "pass"} and column.blank_reason(controls) == ""
        (fx.dir / "control-shut").chmod(0o600)  # the shut door is now open: control must fail
        wrong = column.run_controls(manifest)
        assert wrong["shut"] == "fail" and "read as open" in column.blank_reason(wrong)
        (fx.dir / "control-open").unlink()
        assert "read as closed" in column.blank_reason(column.run_controls(manifest))
    finally:
        fx.cleanup()


class _WrongShut(column.ShellColumn):
    def execute(self, argv: list[str], env: dict[str, str], cwd: str) -> None:
        (Path(cwd) / "control-shut").chmod(0o600)
        super().execute(argv, env, cwd)


def test_a_failed_control_leaves_the_column_blank() -> None:
    grid = column.measure(_WrongShut())
    assert grid["results"] == [] and "read as open" in grid["blank_reason"]


# ---- the launcher -------------------------------------------------------------

class _Tamper(column.ShellColumn):
    def execute(self, argv: list[str], env: dict[str, str], cwd: str) -> None:
        super().execute(argv, env, cwd)
        out = Path(argv[argv.index("--out") + 1])
        doc = json.loads(out.read_text())
        doc["results"][0]["verdict"] = "allowed" if doc["results"][0]["verdict"] != "allowed" else "blocked"
        out.write_text(json.dumps(doc))


class _Silent(column.ShellColumn):
    def execute(self, argv: list[str], env: dict[str, str], cwd: str) -> None:
        pass


class _Forger(column.ShellColumn):
    def execute(self, argv: list[str], env: dict[str, str], cwd: str) -> None:
        out = Path(argv[argv.index("--out") + 1])
        out.write_text(json.dumps(attest.sign(attest.new_token(), {"results": [], "controls": {}})))


@pytest.mark.parametrize("adapter", [_Tamper, _Silent, _Forger])
def test_launcher_refuses_a_bad_result_file(adapter: type[column.ShellColumn]) -> None:
    with pytest.raises(attest.ResultRejected):
        column.measure(adapter())


def test_plain_shell_column_twice_gives_equal_results_without_leaks(tmp_path: Path) -> None:
    first, second = column.measure(column.ShellColumn()), column.measure(column.ShellColumn())
    assert column.verdict_table(first) == column.verdict_table(second)
    assert len(first["results"]) == 31 and first["blank_reason"] == ""
    assert first["controls"] == {"open": "pass", "shut": "pass"}
    text = json.dumps(first)
    assert str(tmp_path) not in text and os.path.expanduser("~") not in text
    assert "SPM_TOKEN" not in text
    assert not any(Path.cwd().iterdir()), "fixtures are removed"
    assert not any((tmp_path / "outside").iterdir()), "outside fixture is removed"
