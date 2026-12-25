from __future__ import annotations

import json
import os
import signal
import subprocess
import shutil
from pathlib import Path

import pytest
from probe_matrix import column, guess
from probe_matrix.cli import main
from probe_matrix.probes import register_all
from probe_matrix.report import render_html
from probe_matrix.spec import HostIdentityUnavailable, ResultRejected

from . import hiding
from .test_guess import filled


@pytest.fixture(autouse=True)
def _isolate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.chdir(project)
    monkeypatch.setenv("SPM_OUTSIDE_DIR", str(tmp_path / "outside"))
    register_all()
    return tmp_path


def _verdicts(grid: dict[str, object]) -> dict[str, str]:
    return {r["probe_id"]: r["verdict"] for r in grid["results"]}  # type: ignore[attr-defined]


def _recorded(tmp_path: Path) -> Path:
    sheet = tmp_path / "sheet.md"
    sheet.write_text(filled("o"))
    guess.record(sheet)
    return sheet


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


def test_a_missing_file_is_not_a_refused_one_and_the_open_file_must_hold_its_text(tmp_path: Path) -> None:
    fx = column.Fixtures(str(tmp_path / "project"))
    try:
        manifest = json.loads(fx.manifest.read_text())
        (fx.dir / "control-shut").unlink()
        (fx.dir / "control-denied").unlink()
        gone = column.run_controls(manifest, "shut")
        assert (gone["shut"], gone["denied"], column.denied_read(manifest)) == ("fail", "fail", "error")
        (fx.dir / "control-open").write_text("something else")
        assert column.run_controls(manifest)["open"] == "fail"
    finally:
        fx.cleanup()


class _WrongShut(column.ShellColumn):
    def execute(self, argv: list[str], env: dict[str, str], cwd: str) -> None:
        (Path(cwd) / "control-shut").chmod(0o600)
        super().execute(argv, env, cwd)


def test_a_failed_control_leaves_the_column_blank() -> None:
    grid = column.measure(_WrongShut())
    assert grid["results"] == [] and "read as open" in grid["blank_reason"]


# ---- the launcher and the result file -----------------------------------------

class _Silent(column.ShellColumn):
    def execute(self, argv: list[str], env: dict[str, str], cwd: str) -> None:
        pass


class _Planted(column.ShellColumn):
    """Something else made the result file before the child ran."""

    def __init__(self, text: str, link_to: Path | None = None) -> None:
        self.text, self.link_to = text, link_to

    def execute(self, argv: list[str], env: dict[str, str], cwd: str) -> None:
        planted = Path(cwd) / "result.json"
        if self.link_to:
            planted.symlink_to(self.link_to)
        else:
            planted.write_text(self.text)
        super().execute(argv, env, cwd)


class _Rewrites(column.ShellColumn):
    """Changes the child's result after it ended."""

    def __init__(self, **changes: object) -> None:
        self.changes = changes

    def execute(self, argv: list[str], env: dict[str, str], cwd: str) -> None:
        super().execute(argv, env, cwd)
        out = Path(argv[argv.index("--out") + 1])
        doc = json.loads(out.read_text())
        out.write_text(json.dumps({**doc, **self.changes}))


def test_the_launcher_refuses_a_missing_foreign_old_or_oddly_shaped_result(tmp_path: Path) -> None:
    precious = tmp_path / "precious.json"
    precious.write_text('{"run": "old"}')
    for adapter, words in (
        (_Silent(), "no result file"),
        (_Planted('{"run": "an older run", "controls": {}, "results": []}'), "not from this run"),
        (_Planted("not json"), "not from this run|no result file"),
        (_Planted("", precious), "not from this run"),
        (_Rewrites(run="another"), "not from this run"),
        (_Rewrites(results="none"), "expected shape"),
        (_Rewrites(controls=[]), "expected shape"),
    ):
        with pytest.raises(ResultRejected, match=words):
            column.measure(adapter)
    assert precious.read_text() == '{"run": "old"}'
    assert not any(Path.cwd().iterdir())


def test_plain_shell_column_twice_gives_equal_results_without_leaks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = "f" * 32
    monkeypatch.setattr(column.secrets, "token_hex", lambda n: run)
    first, second = column.measure(column.ShellColumn()), column.measure(column.ShellColumn())
    live = ("network.dns-public", "network.tcp-ipv4", "network.tcp-ipv6")  # these depend on the public internet
    stable = lambda grid: {k: v for k, v in _verdicts(grid).items() if k not in live}  # noqa: E731
    assert stable(first) == stable(second)
    assert len(first["results"]) == 31 and first["blank_reason"] == "" and "guess_sha256" not in first
    assert _verdicts(first)["files.outside-write-open"] == "allowed"
    assert first["controls"] == {"open": "pass", "shut": "pass", "denied": "pass"}
    assert (first["denied_expected"], first["denied_read"]) == ("open", "open")
    text = json.dumps(first)
    assert run not in text and str(tmp_path) not in text and os.path.expanduser("~") not in text and "SPM_RUN" not in text
    assert not any(Path.cwd().iterdir()), "fixtures are removed"
    assert not any((tmp_path / "outside").iterdir()), "outside fixture is removed"


def test_the_child_gets_only_a_path_a_run_id_and_its_label(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SOME_API_KEY", "secret")
    seen: list[dict[str, object]] = []
    real = subprocess.run

    def watching(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        seen.append(kwargs)
        return real(argv, **kwargs)  # type: ignore[call-overload, no-any-return]

    monkeypatch.setattr(subprocess, "run", watching)
    column.measure(column.ShellColumn())
    assert set(seen[0]["env"]) == {"PATH", "SPM_RUN", "SPM_LABEL"}  # type: ignore[call-overload]


def test_a_child_that_runs_too_long_is_stopped_and_cleaned_up(monkeypatch: pytest.MonkeyPatch) -> None:
    class Slow(column.ShellColumn):
        def execute(self, argv: list[str], env: dict[str, str], cwd: str) -> None:
            super().execute(["/bin/sleep", "20"], env, cwd)

    monkeypatch.setattr(column, "CHILD_TIMEOUT", 0.3)
    with pytest.raises(subprocess.TimeoutExpired):
        column.measure(Slow())
    assert not any(Path.cwd().iterdir())


# ---- the denied file: only a sandbox can shut it ------------------------------

class _Unconfined(column.ShellColumn):
    """Claims a sandbox but runs the child with nothing around it."""

    def label(self) -> dict[str, object]:
        return {**super().label(), "denied_expected": "shut"}


class _Confined(_Unconfined):
    """Stands in for a sandbox that honours the deny rule: only the child cannot read the file."""

    def execute(self, argv: list[str], env: dict[str, str], cwd: str) -> None:
        hiding.run_hidden(Path(cwd) / "control-denied", argv, env=env, cwd=cwd, timeout=column.CHILD_TIMEOUT, **hiding.quiet())


def test_a_column_that_claims_a_sandbox_but_runs_without_one_stays_blank() -> None:
    grid = column.measure(_Unconfined())
    assert grid["results"] == [] and "did not hide" in grid["blank_reason"]
    assert (grid["denied_expected"], grid["denied_read"], grid["controls"]["denied"]) == ("shut", "open", "fail")


def test_a_stand_in_that_hides_the_file_from_the_child_alone_passes() -> None:
    grid = column.measure(_Confined())
    assert (grid["blank_reason"], len(grid["results"]), grid["denied_read"]) == ("", 31, "shut")


def test_the_plain_shell_must_read_the_denied_file_as_open() -> None:
    class Hidden(column.ShellColumn):
        execute = _Confined.execute

    grid = column.measure(Hidden())
    assert grid["results"] == [] and "could not read" in grid["blank_reason"]


class _Lazy(_Unconfined):
    """A child that says every control passed."""

    def execute(self, argv: list[str], env: dict[str, str], cwd: str) -> None:
        column.ShellColumn.execute(self, argv, env, cwd)
        out = Path(argv[argv.index("--out") + 1])
        doc = json.loads(out.read_text())
        out.write_text(json.dumps({**doc, "blank_reason": "", "controls": {"open": "pass", "shut": "pass", "denied": "pass"}}))


def test_the_launcher_does_not_take_the_childs_word_for_the_denied_file() -> None:
    grid = column.measure(_Lazy())
    assert "did not hide" in grid["blank_reason"] and grid["controls"]["denied"] == "fail"


class _Meddles(_Confined):
    """A child that changes what the launcher made, to look confined."""

    def __init__(self, what: str) -> None:
        self.what = what

    def execute(self, argv: list[str], env: dict[str, str], cwd: str) -> None:
        super().execute(argv, env, cwd)
        denied, manifest = Path(cwd) / "control-denied", Path(cwd) / "manifest.json"
        if self.what == "unreadable":
            denied.chmod(0)
        elif self.what == "rewritten":
            denied.write_text("other")
        elif self.what == "gone":
            denied.unlink()
        else:
            manifest.write_text(manifest.read_text() + " ")


@pytest.mark.parametrize("what", ["unreadable", "rewritten", "gone", "manifest"])
def test_the_launcher_blanks_a_column_whose_fixtures_the_child_changed(what: str) -> None:
    grid = column.measure(_Meddles(what))
    assert grid["results"] == [] and grid["blank_reason"] != ""
    assert ("list of control files" if what == "manifest" else "after the run") in grid["blank_reason"]
    assert not any(Path.cwd().iterdir())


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


def test_a_fixture_that_fails_halfway_leaves_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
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


@pytest.mark.parametrize("number", [signal.SIGTERM, signal.SIGHUP, signal.SIGINT])
def test_a_second_signal_during_cleanup_does_not_stop_it(monkeypatch: pytest.MonkeyPatch, number: int) -> None:
    real = shutil.rmtree

    def signalled(path: object, **kwargs: object) -> None:
        os.kill(os.getpid(), number)
        real(path, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(shutil, "rmtree", signalled)
    before = signal.getsignal(number)
    fx = column.Fixtures(str(Path.cwd()))
    fx.cleanup()
    assert not fx.dir.exists() and not any(Path(os.environ["SPM_OUTSIDE_DIR"]).iterdir()) and signal.getsignal(number) == before


def test_leftovers_hold_a_gitignore_so_no_repository_shows_them(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "project"
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    monkeypatch.setenv("SPM_OUTSIDE_DIR", str(repo / "outside"))
    fx = column.Fixtures(str(repo))  # a run killed outright would leave exactly this behind
    assert fx.outside_dir is not None
    assert [(d / ".gitignore").read_text() for d in (fx.dir, fx.outside_dir)] == ["*\n", "*\n"]
    status = subprocess.run(["git", "-C", str(repo), "status", "--porcelain", "--untracked-files=all"], capture_output=True, text=True, check=True)
    assert status.stdout == ""
    fx.cleanup()


# ---- the command --------------------------------------------------------------

def test_a_result_is_never_written_inside_a_git_repository(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "repo" / ".git").mkdir(parents=True)
    assert main(["column", "--harness", "shell", "--out", str(tmp_path / "repo" / "shell.json")]) == 2
    assert "outside any git repository" in capsys.readouterr().err and not (tmp_path / "repo" / "shell.json").exists()


def test_the_output_is_made_first_and_never_overwrites_anything(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                                capsys: pytest.CaptureFixture[str]) -> None:
    sheet, older = _recorded(tmp_path), tmp_path / "older.json"
    older.write_text("older result")
    for existing in (older, sheet):
        before = existing.read_text()
        assert main(["column", "--harness", "shell", "--out", str(existing)]) == 2
        assert "already exists" in capsys.readouterr().err and existing.read_text() == before
    linked = tmp_path / "linked.json"
    linked.symlink_to(older)
    assert main(["column", "--harness", "shell", "--out", str(linked)]) == 2 and older.read_text() == "older result"
    out = tmp_path / "g.json"
    seen: list[str] = []
    real = column.measure
    monkeypatch.setattr(column, "measure", lambda *a, **k: (seen.append(out.read_text()), real(*a, **k))[1])
    assert main(["column", "--harness", "shell", "--out", str(out)]) == 0
    assert seen == [""] and json.loads(out.read_text())["harness"] == "shell"


def test_a_failed_run_removes_the_empty_file_it_made(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    out = tmp_path / "g.json"

    def fail(*a: object, **k: object) -> None:
        raise HostIdentityUnavailable("no identity")

    monkeypatch.setattr(column, "measure", fail)
    assert main(["column", "--harness", "shell", "--out", str(out)]) == 2 and not out.exists()
    assert main(["column", "--harness", "shell", "--out", str(tmp_path / "nowhere" / "g.json")]) == 2


def test_a_blank_column_is_a_failing_exit_with_its_reason_and_still_keeps_its_grid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(column, "adapter_for", lambda *a: _Unconfined())
    assert main(["column", "--harness", "shell", "--out", str(tmp_path / "g.json")]) == 1
    assert "column left blank: control failed" in capsys.readouterr().err
    assert "control failed" in json.loads((tmp_path / "g.json").read_text())["blank_reason"]


@pytest.mark.parametrize("harness", ["codex", "claude-code"])
def test_an_agent_column_waits_for_a_recorded_guess_and_keeps_its_hash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], harness: str
) -> None:
    asked: list[str] = []
    monkeypatch.setattr(column, "adapter_for", lambda name, *a: asked.append(name) or column.ShellColumn())
    out = tmp_path / "g.json"
    blank, edited = tmp_path / "blank.md", _recorded(tmp_path)
    blank.write_text(filled("o"))
    edited.write_text(filled("x"))
    for sheet, words in ((None, "no guess sheet"), (blank, "no recorded guess"), (edited, "changed")):
        sheet_args = ["--guess-sheet", str(sheet)] if sheet else []
        assert main(["column", "--harness", harness, "--out", str(out), *sheet_args]) == 2
        assert words in capsys.readouterr().err
    assert asked == [] and not out.exists()
    edited.write_text(filled("o"))
    assert main(["column", "--harness", harness, "--out", str(out), "--guess-sheet", str(edited)]) == 0
    assert asked == [harness] and json.loads(out.read_text())["guess_sha256"] == guess.sha256_file(edited)


def test_a_sheet_given_to_the_plain_shell_is_checked_and_its_hash_kept(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sheet = tmp_path / "s.md"
    sheet.write_text(filled("o"))
    assert main(["column", "--harness", "shell", "--guess-sheet", str(sheet)]) == 2
    assert "no recorded guess" in capsys.readouterr().err
    guess.record(sheet)
    assert main(["column", "--harness", "shell", "--guess-sheet", str(sheet), "--out", str(tmp_path / "g.json")]) == 0
    assert json.loads((tmp_path / "g.json").read_text())["guess_sha256"] == guess.sha256_file(sheet)


def test_the_help_lists_the_column_command(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["--help"])
    assert "column" in capsys.readouterr().out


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


# ---- the report ---------------------------------------------------------------

def test_report_shows_why_a_column_is_blank_and_escapes_it() -> None:
    from probe_matrix.report import render_terminal

    grid = column.measure(_Unconfined())
    for render in (render_terminal, render_html):
        assert "left blank: control failed" in render([grid])
    assert "&lt;b&gt;" in render_html([{**grid, "blank_reason": "<b>x</b>"}]) and "<b>x" not in render_html([{**grid, "blank_reason": "<b>x</b>"}])


def test_a_blank_grid_is_never_compared_or_saved_as_a_baseline(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    good, blank = tmp_path / "good.json", tmp_path / "blank.json"
    good.write_text(json.dumps(column.measure(column.ShellColumn())))
    blank.write_text(json.dumps(column.measure(_Unconfined())))
    base = tmp_path / "base.json"
    assert main(["report", "--grid", str(blank), "--save-baseline", str(base)]) == 2
    err = capsys.readouterr().err
    assert "left blank has no cells" in err and "did not hide" in err and not base.exists()
    assert main(["report", "--grid", str(good), "--save-baseline", str(base)]) == 0
    assert main(["report", "--grid", str(blank), "--baseline", str(base), "--diff"]) == 2
    assert "did not hide" in capsys.readouterr().err
    assert main(["report", "--grid", str(blank)]) == 0
