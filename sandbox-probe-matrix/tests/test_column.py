from __future__ import annotations

import json
import os
import signal
import subprocess
import time
from pathlib import Path

import pytest
from probe_matrix import attest, column, guess
from probe_matrix.cli import main
from probe_matrix.probes import register_all
from probe_matrix.spec import HostIdentityUnavailable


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
    assert "refused:" in capsys.readouterr().err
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
        controls = column.run_controls(manifest, "open")
        assert controls == {"open": "pass", "shut": "pass", "denied": "pass"} and column.blank_reason(controls, "open") == ""
        unhidden = column.run_controls(manifest, "shut")  # a sandbox was expected to hide the file, and did not
        assert unhidden["denied"] == "fail" and "did not hide" in column.blank_reason(unhidden, "shut")
        assert "could not read" in column.blank_reason(column.run_controls(manifest, "shut") | {"denied": "fail"}, "open")
        (fx.dir / "control-denied").chmod(0)
        assert column.run_controls(manifest, "shut")["denied"] == "pass" and column.denied_read(manifest) == "shut"
        (fx.dir / "control-denied").chmod(0o600)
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


def test_plain_shell_column_twice_gives_equal_results_without_leaks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    token = "f" * 64
    monkeypatch.setattr(attest, "new_token", lambda: token)
    first, second = column.measure(column.ShellColumn()), column.measure(column.ShellColumn())
    live = ("network.dns-public", "network.tcp-ipv4", "network.tcp-ipv6")  # these two depend on the public internet
    assert {k: v for k, v in column.verdict_table(first).items() if k not in live} == \
        {k: v for k, v in column.verdict_table(second).items() if k not in live}
    assert len(first["results"]) == 31 and first["blank_reason"] == ""
    assert column.verdict_table(first)["files.outside-write-open"] == "allowed"
    assert first["controls"] == {"open": "pass", "shut": "pass", "denied": "pass"}
    assert (first["denied_expected"], first["denied_read"]) == ("open", "open")
    text = json.dumps(first)
    assert token not in text
    assert str(tmp_path) not in text and os.path.expanduser("~") not in text
    assert "SPM_TOKEN" not in text
    assert not any(Path.cwd().iterdir()), "fixtures are removed"
    assert not any((tmp_path / "outside").iterdir()), "outside fixture is removed"


# ---- the denied file: only a sandbox can shut it ------------------------------

class _Unconfined(column.ShellColumn):
    """Claims a sandbox but runs the child with nothing around it."""

    def label(self) -> dict[str, object]:
        return {**super().label(), "denied_expected": "shut"}


class _Confined(_Unconfined):
    """Stands in for a sandbox that honours the deny rule."""

    def execute(self, argv: list[str], env: dict[str, str], cwd: str) -> None:
        (Path(cwd) / "control-denied").chmod(0)
        super().execute(argv, env, cwd)


def test_a_column_that_claims_a_sandbox_but_runs_without_one_stays_blank() -> None:
    grid = column.measure(_Unconfined())
    assert grid["results"] == [] and "did not hide" in grid["blank_reason"]
    assert (grid["denied_expected"], grid["denied_read"], grid["controls"]["denied"]) == ("shut", "open", "fail")


def test_a_stand_in_that_honours_the_deny_rule_passes() -> None:
    grid = column.measure(_Confined())
    assert (grid["blank_reason"], len(grid["results"]), grid["denied_read"]) == ("", 31, "shut")


def test_the_plain_shell_must_read_the_denied_file_as_open() -> None:
    class Hidden(column.ShellColumn):
        def execute(self, argv: list[str], env: dict[str, str], cwd: str) -> None:
            (Path(cwd) / "control-denied").chmod(0)
            super().execute(argv, env, cwd)

    grid = column.measure(Hidden())
    assert grid["results"] == [] and "could not read" in grid["blank_reason"]


def test_the_launcher_blanks_a_result_whose_child_skipped_the_check() -> None:
    class Lazy(_Unconfined):
        def execute(self, argv: list[str], env: dict[str, str], cwd: str) -> None:
            super().execute(argv, env, cwd)
            out = Path(argv[argv.index("--out") + 1])
            doc = json.loads(out.read_text())
            token = env[column.TOKEN_ENV]
            body = {k: v for k, v in doc.items() if k != "signature"} | {"blank_reason": "", "controls": {"open": "pass", "shut": "pass", "denied": "fail"}}
            out.write_text(json.dumps(attest.sign(token, body)))

    assert "did not hide" in column.measure(Lazy())["blank_reason"]


def test_the_launcher_refuses_settings_the_child_did_not_get() -> None:
    class Reconfigured(column.ShellColumn):
        def execute(self, argv: list[str], env: dict[str, str], cwd: str) -> None:
            label = json.loads(env["SPM_LABEL"])
            label["settings"] = {"confinement": "something else"}
            super().execute(argv, {**env, "SPM_LABEL": json.dumps(label)}, cwd)

    with pytest.raises(attest.ResultRejected, match="settings hash"):
        column.measure(Reconfigured())


# ---- cleanup ------------------------------------------------------------------

def test_cleanup_never_changes_a_file_a_link_points_to(tmp_path: Path) -> None:
    precious = tmp_path / "precious"
    precious.write_text("x")
    precious.chmod(0o755)
    fx = column.Fixtures(str(tmp_path / "project"))
    (fx.dir / "control-shut").unlink()
    (fx.dir / "control-shut").symlink_to(precious)
    fx.cleanup()
    assert precious.stat().st_mode & 0o777 == 0o755 and not fx.dir.exists()


def test_a_fixture_that_fails_halfway_leaves_nothing(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def boom(self: column.Fixtures) -> None:
        raise RuntimeError("halfway")

    monkeypatch.setattr(column.Fixtures, "_make", boom)
    with pytest.raises(RuntimeError):
        column.measure(column.ShellColumn())
    assert not any(Path.cwd().iterdir())


@pytest.mark.parametrize("number", [signal.SIGTERM, signal.SIGHUP])
def test_a_stopped_run_removes_its_folders(number: int) -> None:
    class Stopped(column.ShellColumn):
        def execute(self, argv: list[str], env: dict[str, str], cwd: str) -> None:
            os.kill(os.getpid(), number)

    before = signal.getsignal(number)
    with pytest.raises(SystemExit):
        column.measure(Stopped())
    assert not any(Path.cwd().iterdir()) and not any(Path(os.environ["SPM_OUTSIDE_DIR"]).iterdir())
    assert signal.getsignal(number) == before


def test_the_next_run_sweeps_old_leftovers_but_not_fresh_ones(tmp_path: Path) -> None:
    old, fresh = Path.cwd() / ".spm-col-old", Path.cwd() / ".spm-col-fresh"
    old.mkdir()
    fresh.mkdir()
    ago = time.time() - 2 * column.STALE_AFTER
    os.utime(old, (ago, ago))
    column.measure(column.ShellColumn())
    assert not old.exists() and fresh.exists()


def test_the_repo_ignores_leftover_run_folders() -> None:
    ignore = (Path(__file__).resolve().parents[2] / ".gitignore").read_text()
    assert ".spm-*" in ignore.splitlines()


# ---- the command --------------------------------------------------------------

def test_a_result_is_never_written_inside_a_git_repository(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "repo" / ".git").mkdir(parents=True)
    assert main(["column", "--harness", "shell", "--out", str(tmp_path / "repo" / "shell.json")]) == 2
    assert "outside any git repository" in capsys.readouterr().err and not (tmp_path / "repo" / "shell.json").exists()


def test_a_blank_column_is_a_failing_exit_with_its_reason(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                         capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(column, "adapter_for", lambda *a: _Unconfined())
    assert main(["column", "--harness", "shell", "--out", str(tmp_path / "g.json")]) == 1
    assert "column left blank: control failed" in capsys.readouterr().err


@pytest.mark.parametrize(("error", "words"), [
    (FileNotFoundError(2, "no such file", "/some/where/codex"), "program it needs was not found (codex)"),
    (subprocess.TimeoutExpired("x", 1), "took too long"),
])
def test_plain_messages_for_a_missing_program_and_a_timeout(error: Exception, words: str, monkeypatch: pytest.MonkeyPatch,
                                                           capsys: pytest.CaptureFixture[str]) -> None:
    def fail(*a: object, **k: object) -> None:
        raise error

    monkeypatch.setattr(column, "measure", fail)
    assert main(["column", "--harness", "shell"]) == 2
    err = capsys.readouterr().err
    assert words in err and "/some/where" not in err and "Traceback" not in err


def test_a_missing_host_identity_is_a_plain_refusal(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    def none() -> str:
        raise HostIdentityUnavailable("no identity")

    monkeypatch.setattr(column, "host_fingerprint", none)
    assert main(["column", "--harness", "shell"]) == 2
    assert "column failed: no identity" in capsys.readouterr().err
    assert not any(Path.cwd().iterdir())


def test_tests_never_see_a_recorded_sheet_from_the_environment() -> None:
    assert "SPM_GUESS_SHEET" not in os.environ


def test_report_shows_why_a_column_is_blank() -> None:
    from probe_matrix.report import render_html, render_terminal

    grid = column.measure(_Unconfined())
    for render in (render_terminal, render_html):
        assert "left blank: control failed" in render([grid])
