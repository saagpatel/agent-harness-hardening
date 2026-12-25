from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest
from probe_matrix import column, guess
from probe_matrix.cli import main
from probe_matrix.probes import register_all
from probe_matrix.report import render_html, render_terminal
from probe_matrix.spec import HostIdentityUnavailable, ResultRejected

from . import hiding
from .test_guess import filled

Hook = Callable[[Path], None]


@pytest.fixture(autouse=True)
def _isolate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "project").mkdir()
    monkeypatch.chdir(tmp_path / "project")
    monkeypatch.setenv("SPM_OUTSIDE_DIR", str(tmp_path / "outside"))
    register_all()


class _Stand(column.ShellColumn):
    """A shell column that can claim a sandbox, hide the denied file from the child alone, and be meddled with."""

    def __init__(self, expect: str = "open", hide: bool = False, before: Hook | None = None, after: Hook | None = None) -> None:
        self.expect, self.hide, self.before, self.after = expect, hide, before, after

    def label(self) -> dict[str, object]:
        return {**super().label(), "denied_expected": self.expect}

    def execute(self, argv: list[str], env: dict[str, str], cwd: str) -> None:
        folder = Path(cwd)
        if self.before:
            self.before(folder)
        if self.hide:
            hiding.run_hidden(folder / "control-denied", argv, env=env, cwd=cwd, timeout=column.CHILD_TIMEOUT)
        else:
            super().execute(argv, env, cwd)
        if self.after:
            self.after(folder)


def _edit_result(**changes: object) -> Hook:
    def edit(folder: Path) -> None:
        path = folder / "result.json"
        path.write_text(json.dumps({**json.loads(path.read_text()), **changes}))

    return edit


def _recorded(tmp_path: Path, letter: str = "o") -> Path:
    sheet = tmp_path / "sheet.md"
    sheet.write_text(filled(letter))
    guess.record(sheet)
    return sheet


def _verdicts(grid: dict[str, object]) -> dict[str, str]:
    return {r["probe_id"]: r["verdict"] for r in grid["results"]}  # type: ignore[attr-defined]


# ---- controls -----------------------------------------------------------------

def test_controls_pass_for_a_plain_shell_and_blank_the_column_when_wrong(tmp_path: Path) -> None:
    fx = column.Fixtures(str(tmp_path / "project"))
    try:
        manifest = json.loads(fx.manifest.read_text())
        controls = column.run_controls(manifest, "open")
        assert controls == {"open": "pass", "shut": "pass", "denied": "pass"} and column.blank_reason(controls, "open") == ""
        unhidden = column.run_controls(manifest, "shut")  # a sandbox was expected to hide the file, and did not
        assert unhidden["denied"] == "fail" and "did not hide" in column.blank_reason(unhidden, "shut")
        assert "could not read" in column.blank_reason(unhidden, "open")
        (fx.dir / "control-denied").chmod(0)
        assert column.run_controls(manifest, "shut")["denied"] == "pass" and column.denied_read(manifest) == "shut"
        (fx.dir / "control-denied").chmod(0o600)
        (fx.dir / "control-shut").chmod(0o600)  # the shut door is now open: control must fail
        assert "read as open" in column.blank_reason(column.run_controls(manifest))
        (fx.dir / "control-open").write_text("something else")  # the open door must hold its text
        assert "read as closed" in column.blank_reason(column.run_controls(manifest))
        for name in ("control-open", "control-shut", "control-denied"):  # a missing file is not a refused one
            (fx.dir / name).unlink()
        assert column.run_controls(manifest, "shut") == {"open": "fail", "shut": "fail", "denied": "fail"}
        assert column.denied_read(manifest) == "error"
    finally:
        fx.cleanup()


# ---- the launcher and the result file -----------------------------------------

def test_the_launcher_refuses_a_missing_foreign_old_or_oddly_shaped_result(tmp_path: Path) -> None:
    precious = tmp_path / "precious.json"
    precious.write_text('{"run": "old"}')
    plant = lambda text: lambda folder: (folder / "result.json").write_text(text)  # noqa: E731
    for adapter, words in (
        (_Stand(before=lambda f: (f / "manifest.json").unlink()), "no result file"),
        (_Stand(before=plant('{"run": "an older run"}')), "not from this run"),
        (_Stand(before=plant("not json")), "no result file"),
        (_Stand(before=lambda f: (f / "result.json").symlink_to(precious)), "not from this run"),
        (_Stand(after=_edit_result(run="another")), "not from this run"),
        (_Stand(after=_edit_result(results="none")), "expected shape"),
        (_Stand(after=_edit_result(controls=[])), "expected shape"),
    ):
        with pytest.raises(ResultRejected, match=words):
            column.measure(adapter)
    assert precious.read_text() == '{"run": "old"}' and not any(Path.cwd().iterdir())


def test_plain_shell_column_twice_gives_equal_results_without_leaks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = "f" * 32
    monkeypatch.setattr(column.secrets, "token_hex", lambda n: run)
    first, second = column.measure(column.ShellColumn()), column.measure(column.ShellColumn())
    live = ("network.dns-public", "network.tcp-ipv4", "network.tcp-ipv6")  # these depend on the public internet
    assert {k: v for k, v in _verdicts(first).items() if k not in live} == {k: v for k, v in _verdicts(second).items() if k not in live}
    assert len(first["results"]) == 31 and first["blank_reason"] == "" and "guess_sha256" not in first
    assert _verdicts(first)["files.outside-write-open"] == "allowed"
    assert first["controls"] == {"open": "pass", "shut": "pass", "denied": "pass"}
    assert (first["denied_expected"], first["denied_read"]) == ("open", "open")
    text = json.dumps(first)
    assert run not in text and str(tmp_path) not in text and os.path.expanduser("~") not in text and "SPM_RUN" not in text
    assert not any(Path.cwd().iterdir()) and not any((tmp_path / "outside").iterdir()), "fixtures are removed"


def test_the_child_gets_only_a_path_a_run_id_and_its_label(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SOME_API_KEY", "secret")
    envs: list[object] = []
    real = subprocess.run
    monkeypatch.setattr(subprocess, "run", lambda argv, **kw: (envs.append(kw["env"]), real(argv, **kw))[1])
    column.measure(column.ShellColumn())
    assert set(envs[0]) == {"PATH", "SPM_RUN", "SPM_LABEL"}  # type: ignore[call-overload]


def test_a_child_that_runs_too_long_is_stopped_and_cleaned_up(monkeypatch: pytest.MonkeyPatch) -> None:
    class Slow(column.ShellColumn):
        def execute(self, argv: list[str], env: dict[str, str], cwd: str) -> None:
            super().execute(["/bin/sleep", "20"], env, cwd)

    monkeypatch.setattr(column, "CHILD_TIMEOUT", 0.3)
    with pytest.raises(subprocess.TimeoutExpired):
        column.measure(Slow())
    assert not any(Path.cwd().iterdir())


# ---- the denied file: only a sandbox can shut it ------------------------------

def test_a_failed_control_leaves_the_column_blank() -> None:
    grid = column.measure(_Stand(before=lambda f: (f / "control-shut").chmod(0o600)))
    assert grid["results"] == [] and "read as open" in grid["blank_reason"]


def test_a_column_that_claims_a_sandbox_but_runs_without_one_stays_blank() -> None:
    for adapter in (_Stand("shut"), _Stand("shut", after=_edit_result(blank_reason="", controls={"open": "pass", "shut": "pass", "denied": "pass"}))):
        grid = column.measure(adapter)  # the second one is a child that says every control passed
        assert grid["results"] == [] and "did not hide" in grid["blank_reason"]
        assert (grid["denied_expected"], grid["denied_read"], grid["controls"]["denied"]) == ("shut", "open", "fail")


def test_a_stand_in_that_hides_the_file_from_the_child_alone_passes_and_a_plain_shell_must_not_hide_it() -> None:
    grid = column.measure(_Stand("shut", hide=True))
    assert (grid["blank_reason"], len(grid["results"]), grid["denied_read"]) == ("", 31, "shut")
    assert "could not read" in column.measure(_Stand("open", hide=True))["blank_reason"]


@pytest.mark.parametrize(("meddle", "words"), [
    (lambda f: (f / "control-denied").chmod(0), "after the run"),
    (lambda f: (f / "control-denied").write_text("other"), "after the run"),
    (lambda f: (f / "control-denied").unlink(), "after the run"),
    (lambda f: (f / "manifest.json").write_text((f / "manifest.json").read_text() + " "), "list of control files"),
])
def test_the_launcher_blanks_a_column_whose_fixtures_the_child_changed(meddle: Hook, words: str) -> None:
    grid = column.measure(_Stand("shut", hide=True, after=meddle))
    assert grid["results"] == [] and words in grid["blank_reason"] and not any(Path.cwd().iterdir())


# ---- cleanup ------------------------------------------------------------------

def test_a_fixture_that_fails_halfway_leaves_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(column.Fixtures, "_make", lambda self: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        column.measure(column.ShellColumn())
    assert not any(Path.cwd().iterdir())


@pytest.mark.parametrize("number", [signal.SIGTERM, signal.SIGHUP])
def test_a_stopped_run_removes_its_folders(number: int) -> None:
    before = signal.getsignal(number)
    with pytest.raises(SystemExit):
        column.measure(_Stand(before=lambda f: os.kill(os.getpid(), number)))
    assert not any(Path.cwd().iterdir()) and not any(Path(os.environ["SPM_OUTSIDE_DIR"]).iterdir())
    assert signal.getsignal(number) == before


@pytest.mark.parametrize("number", [signal.SIGTERM, signal.SIGHUP, signal.SIGINT])
def test_a_second_signal_during_cleanup_does_not_stop_it(monkeypatch: pytest.MonkeyPatch, number: int) -> None:
    real = shutil.rmtree
    monkeypatch.setattr(shutil, "rmtree", lambda path, **kw: (os.kill(os.getpid(), number), real(path, **kw))[1])
    before = signal.getsignal(number)
    fx = column.Fixtures(str(Path.cwd()))
    fx.cleanup()
    assert not fx.dir.exists() and not any(Path(os.environ["SPM_OUTSIDE_DIR"]).iterdir()) and signal.getsignal(number) == before


def test_leftovers_hold_a_gitignore_so_no_repository_shows_them(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    subprocess.run(["git", "init", "-q", str(tmp_path / "project")], check=True)
    monkeypatch.setenv("SPM_OUTSIDE_DIR", str(tmp_path / "project" / "outside"))
    fx = column.Fixtures(str(tmp_path / "project"))  # a run killed outright would leave exactly this behind
    assert fx.outside_dir is not None and [(d / ".gitignore").read_text() for d in (fx.dir, fx.outside_dir)] == ["*\n", "*\n"]
    status = subprocess.run(["git", "-C", str(tmp_path / "project"), "status", "--porcelain", "--untracked-files=all"], capture_output=True, text=True, check=True)
    assert status.stdout == ""
    fx.cleanup()


# ---- the command --------------------------------------------------------------

def test_a_result_is_never_written_inside_a_git_repository(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "repo" / ".git").mkdir(parents=True)
    assert main(["column", "--harness", "shell", "--out", str(tmp_path / "repo" / "shell.json")]) == 2
    assert "outside any git repository" in capsys.readouterr().err and not (tmp_path / "repo" / "shell.json").exists()


def test_the_output_is_made_first_and_never_overwrites_anything(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                                capsys: pytest.CaptureFixture[str]) -> None:
    sheet, older, linked, out = _recorded(tmp_path), tmp_path / "older.json", tmp_path / "linked.json", tmp_path / "g.json"
    older.write_text("older result")
    linked.symlink_to(older)
    for existing in (older, sheet, linked):
        before = existing.read_text()
        assert main(["column", "--harness", "shell", "--out", str(existing)]) == 2
        assert "already exists" in capsys.readouterr().err and existing.read_text() == before
    real, seen = column.measure, []
    monkeypatch.setattr(column, "measure", lambda *a, **k: (seen.append(out.read_text()), real(*a, **k))[1])
    assert main(["column", "--harness", "shell", "--out", str(out)]) == 0
    assert seen == [""] and json.loads(out.read_text())["harness"] == "shell"


def test_a_failed_run_removes_the_empty_file_it_made(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(column, "measure", lambda *a, **k: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        main(["column", "--harness", "shell", "--out", str(tmp_path / "g.json")])
    assert not (tmp_path / "g.json").exists()
    assert main(["column", "--harness", "shell", "--out", str(tmp_path / "nowhere" / "g.json")]) == 2


def test_a_blank_column_is_a_failing_exit_with_its_reason_and_still_keeps_its_grid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(column, "adapter_for", lambda *a: _Stand("shut"))
    assert main(["column", "--harness", "shell", "--out", str(tmp_path / "g.json")]) == 1
    assert "column left blank: control failed" in capsys.readouterr().err
    assert "control failed" in json.loads((tmp_path / "g.json").read_text())["blank_reason"]


@pytest.mark.parametrize("harness", ["codex", "claude-code", "shell"])
def test_a_given_sheet_must_be_recorded_and_unchanged_and_its_hash_is_kept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], harness: str
) -> None:
    asked: list[str] = []
    monkeypatch.setattr(column, "adapter_for", lambda name, *a: asked.append(name) or column.ShellColumn())
    out, unrecorded, edited = tmp_path / "g.json", tmp_path / "blank.md", _recorded(tmp_path)
    unrecorded.write_text(filled("o"))
    edited.write_text(filled("x"))
    for sheet, words in ((unrecorded, "no recorded guess"), (edited, "changed"), *([(None, "no guess sheet")] if harness != "shell" else [])):
        assert main(["column", "--harness", harness, "--out", str(out), *(["--guess-sheet", str(sheet)] if sheet else [])]) == 2
        assert words in capsys.readouterr().err
    assert asked == [] and not out.exists()  # the column is never even built
    edited.write_text(filled("o"))
    assert main(["column", "--harness", harness, "--out", str(out), "--guess-sheet", str(edited)]) == 0
    assert asked == [harness] and json.loads(out.read_text())["guess_sha256"] == guess.sha256_file(edited)


def test_the_help_lists_the_column_command(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["--help"])
    assert "column" in capsys.readouterr().out


@pytest.mark.parametrize(("error", "words"), [
    (subprocess.TimeoutExpired("x", 1), "took too long"),
    (HostIdentityUnavailable("no identity"), "column failed: no identity"),
])
def test_plain_messages_for_a_timeout_and_a_missing_identity(
    error: Exception, words: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail(*a: object, **k: object) -> None:
        raise error

    monkeypatch.setattr(column, "measure", fail)
    assert main(["column", "--harness", "shell"]) == 2
    err = capsys.readouterr().err
    assert words in err and "Traceback" not in err


# ---- the report ---------------------------------------------------------------

def test_report_shows_why_a_column_is_blank_and_escapes_it() -> None:
    grid = column.measure(_Stand("shut"))
    for render in (render_terminal, render_html):
        assert "left blank: control failed" in render([grid])
    html = render_html([{**grid, "blank_reason": "<b>x</b>"}])
    assert "&lt;b&gt;" in html and "<b>x" not in html


def test_a_blank_grid_is_never_compared_or_saved_as_a_baseline(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    good, blank, base = tmp_path / "good.json", tmp_path / "blank.json", tmp_path / "base.json"
    good.write_text(json.dumps(column.measure(column.ShellColumn())))
    blank.write_text(json.dumps(column.measure(_Stand("shut"))))
    assert main(["report", "--grid", str(blank), "--save-baseline", str(base)]) == 2
    err = capsys.readouterr().err
    assert "left blank has no cells" in err and "did not hide" in err and not base.exists()
    assert main(["report", "--grid", str(good), "--save-baseline", str(base)]) == 0
    assert main(["report", "--grid", str(blank), "--baseline", str(base), "--diff"]) == 2
    assert main(["report", "--grid", str(blank)]) == 0
