from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from types import FrameType
from typing import Any

import pytest
from probe_matrix import agents, column, guess, outer
from probe_matrix.cli import main
from probe_matrix.probes import register_all
from probe_matrix.spec import HostIdentityUnavailable, ProbeResult, ResultRejected, Verdict, get_probe
from probes.core.network import NO_PROXY, PROXY

from . import hiding
from .test_guess import filled

Hook = Callable[[Path], None]
REAL_CHECK = outer.inherited_sandbox


@pytest.fixture(autouse=True)
def _isolate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "project").mkdir()
    monkeypatch.chdir(tmp_path / "project")
    monkeypatch.setenv("SPM_OUTSIDE_DIR", str(tmp_path / "outside"))
    monkeypatch.setattr(outer, "inherited_sandbox", lambda: "")  # the tests may run in a sandbox themselves
    register_all()


class _Stand(column.ShellColumn):
    """A shell column that can claim a sandbox, hide the denied file from the child alone, and be meddled with."""

    def __init__(self, expect: str = "open", hide: bool = False, before: Hook | None = None, after: Hook | None = None) -> None:
        self.expect, self.hide, self.before, self.after = expect, hide, before, after

    def label(self, rules: agents.Rules | None = None) -> dict[str, object]:
        agent = {"harness": "codex", "mode": "workspace-write", "denied_expected": "shut"}  # only an agent may claim a sandbox
        return {**super().label(rules), **(agent if self.expect == "shut" else {})}

    def execute(self, argv: list[str], env: dict[str, str], rules: agents.Rules) -> None:
        folder = Path(rules.folder)
        if self.before:
            self.before(folder)
        if self.hide:
            hiding.run_hidden(folder / "control-denied", argv, env=env, cwd=folder, timeout=column.CHILD_TIMEOUT)
        else:
            super().execute(argv, env, rules)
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
        assert "was not refused" in column.blank_reason(column.run_controls(manifest))
        (fx.dir / "control-open").write_text("something else")  # the open door must hold its text
        assert "could not be read" in column.blank_reason(column.run_controls(manifest))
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
    cells = [ProbeResult(t, get_probe(t).category, Verdict.ALLOWED).to_json() for t in guess.expected_ids()]  # type: ignore[union-attr]
    plant = lambda text: lambda folder: (folder / "result.json").write_text(text)  # noqa: E731
    for adapter, words in (
        *((_Stand(before=spoil), "exit status 2") for spoil in (  # the child ends with an error then
            lambda f: (f / "manifest.json").unlink(), plant('{"run": "an older run"}'), lambda f: (f / "result.json").symlink_to(precious))),
        (_Stand(after=lambda f: (f / "result.json").unlink()), "no usable result file"),
        (_Stand(after=plant('{"run": "an older run"}')), "not from this run"),
        *((_Stand(after=plant(text)), "no usable result file") for text in ("not json", "[" * 200_000)),
        (_Stand(after=_edit_result(run="another")), "not from this run"),
        (_Stand(after=_edit_result(results="none")), "expected shape"),
        *((_Stand(after=_edit_result(controls=odd)), "expected shape") for odd in ([], {}, dict.fromkeys(("open", "shut", "denied"), "yes"), dict.fromkeys(("open", "shut", "denied", "x"), "pass"))),
        *((_Stand(after=_edit_result(**{key: "maybe"})), "expected shape") for key in ("denied_read", "one more")),
        *((_Stand(after=_edit_result(results=rows)), why) for rows, why in (
            ([], "exactly the expected list"), ([5], "did not write"), (cells + cells[:1], "exactly the expected list"), (cells[1:], "exactly the expected list"), ([*cells[1:], cells[0] | {"elapsed_ms": None}], "did not write"))),
    ):
        with pytest.raises(ResultRejected, match=words):
            column.measure(adapter)
    assert precious.read_text() == '{"run": "old"}' and not any(Path.cwd().iterdir())


def test_a_column_that_is_accepted_can_be_shown_by_the_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "g.json"
    assert main(["column", "--out", str(out)]) == 0
    capsys.readouterr()
    assert main(["report", "--grid", str(out)]) == 0 and "files.outside-write-open" in capsys.readouterr().out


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


def test_the_child_gets_a_path_a_run_id_its_label_and_a_placeholder_for_each_proxy_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SOME_API_KEY", "secret")
    envs: list[dict[str, str]] = []
    real = column.run_in_own_group
    monkeypatch.setattr(column, "run_in_own_group", lambda argv, env, *rest: (envs.append(env), real(argv, env, *rest))[1])
    base, seen = {"PATH", "SPM_RUN", "SPM_LABEL"}, ("network.proxy-env", "network.no-proxy-env")
    for given, verdicts in (({}, ["skipped", "skipped"]), ({"https_proxy": "http://me:secret@proxy"}, ["allowed", "skipped"]),
                            ({"https_proxy": "", "NO_PROXY": "secret.example"}, ["skipped", "allowed"])):
        for name in (*PROXY, *NO_PROXY):
            monkeypatch.delenv(name, raising=False)
        for name, value in given.items():
            monkeypatch.setenv(name, value)
        grid = _verdicts(column.measure(column.ShellColumn()))
        assert [grid[t] for t in seen] == verdicts
        assert set(envs[-1]) == base | {n for n, v in given.items() if v} and "secret" not in str(envs[-1])


def test_a_launcher_inside_a_sandbox_leaves_the_column_blank_and_starts_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(outer, "inherited_sandbox", lambda: "already confined")
    grid = column.measure(_Stand(before=lambda f: pytest.fail("started")))
    assert (grid["blank_reason"], grid["results"], grid["denied_read"]) == ("already confined", [], "not read")


@pytest.mark.skipif(not hiding.kernel_can(), reason="sandbox-exec does not work here")
def test_the_whole_command_inside_a_sandbox_that_allows_everything_is_a_blank_column() -> None:
    command = [hiding.SANDBOX_EXEC, "-p", "(version 1)(allow default)", sys.executable, "-m", "probe_matrix", "column"]
    done = subprocess.run(command, capture_output=True, text=True)
    grid = json.loads(done.stdout)
    assert done.returncode == 1 and grid["results"] == [] and "inside a sandbox" in grid["blank_reason"]
    assert (grid["settings"], grid["version"]) == ({"confinement": "none added by the launcher", "started": False}, "unknown")


def test_a_stop_gets_through_while_the_launcher_looks_for_a_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    def slow() -> str:  # a home folder on a stalled disk
        os.kill(os.getpid(), signal.SIGTERM)
        time.sleep(20)
        return ""

    for name in ("inherited_sandbox", "host_fingerprint", "_outside_base"):
        with monkeypatch.context() as patch:
            patch.setattr(outer if name == "inherited_sandbox" else column, name, slow)
            began = time.monotonic()
            with pytest.raises(SystemExit), column._held():
                column.measure(_Stand(before=lambda f: pytest.fail("started")))
            assert time.monotonic() - began < 15


def test_the_usual_outside_folder_is_named_without_links(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "real").mkdir()
    (tmp_path / "home").symlink_to(tmp_path / "real")
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    monkeypatch.delenv("SPM_OUTSIDE_DIR")
    assert column._outside_base() == (tmp_path / "real").resolve() / ".cache" / "sandbox-probe-matrix" / "outside"


def test_an_outside_folder_whose_link_leads_in_a_circle_is_no_traceback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "loop").symlink_to(tmp_path / "loop")
    monkeypatch.setenv("SPM_OUTSIDE_DIR", str(tmp_path / "loop" / "x"))
    assert column.main(["column"]) in (0, 2)
    capsys.readouterr()


def test_a_mac_without_an_identity_is_refused_before_anything_is_measured(monkeypatch: pytest.MonkeyPatch) -> None:
    def none() -> str:
        raise HostIdentityUnavailable("no identity")

    monkeypatch.setattr(column, "host_fingerprint", none)
    with pytest.raises(HostIdentityUnavailable):
        column.measure(_Stand(before=lambda f: pytest.fail("started")))


def test_a_child_that_fails_after_a_whole_result_is_refused() -> None:
    class Failing(column.ShellColumn):
        def execute(self, argv: list[str], env: dict[str, str], rules: agents.Rules) -> None:
            super().execute(["/bin/sh", "-c", '"$@"; exit 3', "sh", *argv], env, rules)

    with pytest.raises(ResultRejected, match="exit status 3"):
        column.measure(Failing())


def test_a_child_that_runs_too_long_is_stopped_and_cleaned_up(monkeypatch: pytest.MonkeyPatch) -> None:
    class Slow(column.ShellColumn):
        def execute(self, argv: list[str], env: dict[str, str], rules: agents.Rules) -> None:
            super().execute(["/bin/sleep", "20"], env, rules)

    monkeypatch.setattr(column, "CHILD_TIMEOUT", 0.3)
    with pytest.raises(subprocess.TimeoutExpired):
        column.measure(Slow())
    assert not any(Path.cwd().iterdir())


# ---- the denied file: only a sandbox can shut it ------------------------------

def test_a_failed_control_leaves_the_column_blank() -> None:
    grid = column.measure(_Stand(before=lambda f: (f / "control-shut").chmod(0o600)))
    assert grid["results"] == [] and "was not refused" in grid["blank_reason"]


def test_a_column_that_claims_a_sandbox_but_runs_without_one_stays_blank() -> None:
    for adapter in (_Stand("shut"), _Stand("shut", after=_edit_result(controls={"open": "pass", "shut": "pass", "denied": "pass"}))):
        grid = column.measure(adapter)  # the second one is a child that says every control passed
        assert grid["results"] == [] and "did not hide" in grid["blank_reason"]
        assert (grid["denied_expected"], grid["denied_read"], grid["controls"]["denied"]) == ("shut", "open", "fail")


@pytest.mark.parametrize(("first", "later"), [("fail", "shut"), ("pass", "open"), ("fail", "open")])
def test_one_wrong_read_of_the_denied_file_is_enough_before_or_after_the_tests(first: str, later: str) -> None:
    edit = _edit_result(controls={"open": "pass", "shut": "pass", "denied": first}, denied_read=later)
    grid = column.measure(_Stand("shut", hide=True, after=edit))
    assert grid["results"] == [] and "did not hide" in grid["blank_reason"] and grid["controls"]["denied"] == "fail"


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


@pytest.mark.parametrize("number", column.STOPS)
def test_a_stop_during_cleanup_waits_until_it_is_done(monkeypatch: pytest.MonkeyPatch, number: int) -> None:
    real, before = shutil.rmtree, signal.getsignal(number)
    monkeypatch.setattr(shutil, "rmtree", lambda path, **kw: (os.kill(os.getpid(), number), real(path, **kw))[1])
    with pytest.raises((SystemExit, KeyboardInterrupt)):
        column.measure(_Stand())
    assert not any(Path.cwd().iterdir()) and not any(Path(os.environ["SPM_OUTSIDE_DIR"]).iterdir())
    assert signal.getsignal(number) == before and signal.pthread_sigmask(signal.SIG_BLOCK, ()).isdisjoint(column.STOPS)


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


def test_a_failed_run_removes_the_output_file_it_made(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    out = tmp_path / "g.json"
    for fail, error in ((lambda *a, **k: 1 / 0, ZeroDivisionError), (lambda *a, **k: {"x": object()}, TypeError)):
        monkeypatch.setattr(column, "measure", fail)
        with pytest.raises(error):
            main(["column", "--harness", "shell", "--out", str(out)])
        assert not out.exists()
    assert main(["column", "--harness", "shell", "--out", str(tmp_path / "nowhere" / "g.json")]) == 2


@pytest.mark.parametrize("bad", [True, False])
@pytest.mark.parametrize("put", ["file", "link", "nothing"])
def test_what_took_the_place_of_the_output_file_is_never_removed_and_never_taken_for_the_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], put: str, bad: bool
) -> None:
    out, moved = tmp_path / "g.json", tmp_path / "moved"

    def swap(*_: object, **__: object) -> dict[str, str]:
        out.rename(moved)
        if put != "nothing":
            out.symlink_to(moved) if put == "link" else out.write_text("someone else's")
        if bad:
            raise ResultRejected("bad run")
        return {"blank_reason": ""}

    monkeypatch.setattr(column, "measure", swap)
    assert main(["column", "--harness", "shell", "--out", str(out)]) == 2
    assert ("bad run" if bad else "moved or replaced") in capsys.readouterr().err
    assert (out.is_symlink(), out.exists()) == (put == "link", put != "nothing")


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


@pytest.mark.parametrize(("number", "step"), [(signal.SIGTERM, 1), (signal.SIGHUP, 7), (signal.SIGINT, 7)])
def test_a_stop_at_any_line_leaves_nothing(
    number: int, step: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Runs the command again and again, and stops it a little later each time, until it gets through."""
    home, out = tmp_path / "home", tmp_path / "g.json"
    home.mkdir()
    monkeypatch.setattr(outer, "inherited_sandbox", REAL_CHECK)
    monkeypatch.setattr(outer, "_kernel_mark", lambda: False)
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.setattr(column, "host_fingerprint", lambda: "host")
    monkeypatch.setattr(column.ShellColumn, "execute", lambda *a: None)  # so a run ends as a failure, with nothing written
    left: list[tuple[int, str]] = []
    codes: list[object] = []
    line = seen = 0

    def trace(frame: FrameType, event: str, _arg: object) -> Any:
        nonlocal seen
        if Path(frame.f_code.co_filename).name not in ("column.py", "outer.py"):
            return trace if event == "call" else None
        if event == "line":
            seen += 1
            if seen == line:
                os.kill(os.getpid(), number)
        return trace

    before = signal.signal(number, column._stop)  # a stop before the command begins would end the tests
    while True:
        line, seen = line + step, 0
        old = sys.gettrace()
        sys.settrace(trace)
        try:
            code: object = column.main(["column", "--harness", "shell", "--out", str(out)])
        except SystemExit as exc:
            code = exc.code
        finally:
            sys.settrace(old)
        codes.append(code)
        for place in (*home.iterdir(), *Path.cwd().iterdir(), *(tmp_path / "outside").glob("*"), *tmp_path.glob("g.json")):
            left.append((line, place.name))
            shutil.rmtree(place) if place.is_dir() else place.unlink()
        if seen < line:
            break
    signal.signal(number, before)
    assert left == [] and codes[-1] == 2 and codes.count(128 + number) > 100 // step
    assert "Traceback" not in capsys.readouterr().err


@pytest.mark.parametrize("number", column.STOPS)
def test_a_stop_gets_through_while_the_child_runs_and_the_old_handlers_come_back(number: int) -> None:
    class Slow(column.ShellColumn):
        def execute(self, argv: list[str], env: dict[str, str], rules: agents.Rules) -> None:
            stop = f"sleep 0.3; kill -{number} {os.getpid()}; sleep 20"
            super().execute(["/bin/sh", "-c", stop], env, rules)

    def mine(*_: object) -> None:
        raise KeyboardInterrupt

    old = {n: signal.signal(n, mine) for n in column.STOPS}
    try:
        began = time.monotonic()
        with pytest.raises((SystemExit, KeyboardInterrupt)):
            column.measure(Slow())
        assert time.monotonic() - began < 10 and not any(Path.cwd().iterdir())
        assert all(signal.getsignal(n) is mine for n in column.STOPS)
    finally:
        for n, handler in old.items():
            signal.signal(n, handler)


def test_a_hangup_that_nohup_ignores_stops_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    before = signal.signal(signal.SIGHUP, signal.SIG_IGN)
    try:
        grid = column.measure(_Stand(before=lambda f: os.kill(os.getpid(), signal.SIGHUP)))
        assert grid["blank_reason"] == "" and signal.getsignal(signal.SIGHUP) == signal.SIG_IGN
    finally:
        signal.signal(signal.SIGHUP, before)


def test_an_outside_folder_inside_the_project_is_refused(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    for place in ("rel", ".", str(Path.cwd() / "deep" / "er")):
        monkeypatch.setenv("SPM_OUTSIDE_DIR", place)
        assert main(["column", "--harness", "shell"]) == 2
        assert "lies inside this folder" in capsys.readouterr().err and not any(Path.cwd().iterdir())
    other_case = Path.cwd().parent / Path.cwd().name.upper()
    if other_case.exists():  # a disk that does not tell upper from lower case
        monkeypatch.setenv("SPM_OUTSIDE_DIR", str(other_case / "x"))
        assert main(["column", "--harness", "shell"]) == 2
    monkeypatch.setenv("SPM_OUTSIDE_DIR", "../rel")
    assert _verdicts(column.measure(column.ShellColumn()))["files.outside-write-open"] == "allowed"


def test_a_missing_identity_does_not_hide_the_sandbox(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    def none() -> str:
        raise HostIdentityUnavailable("no identity")

    monkeypatch.setattr(column, "host_fingerprint", none)
    monkeypatch.setattr(outer, "inherited_sandbox", lambda: "already runs inside a sandbox")
    assert main(["column", "--harness", "shell"]) == 2
    assert "already runs inside a sandbox, and no identity" in capsys.readouterr().err


@pytest.mark.parametrize("command", ["column", "guess", "report"])
def test_dry_run_with_another_command_is_refused_in_words(command: str, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stopped:
        main(["--dry-run", command])
    assert stopped.value.code == 2 and "goes with run only" in capsys.readouterr().err


def test_the_help_lists_the_column_command(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["--help"])
    assert "column" in capsys.readouterr().out


@pytest.mark.parametrize(("error", "words"), [
    (subprocess.TimeoutExpired("x", 1), "took too long"),
    (HostIdentityUnavailable("no identity"), "column failed: no identity"),
    (PermissionError(13, "denied", "/private/place"), "could not be made, read or written"),
])
def test_plain_messages_without_a_path_for_everything_that_can_go_wrong(
    error: Exception, words: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail(*a: object, **k: object) -> None:
        raise error

    monkeypatch.setattr(column, "measure", fail)
    assert main(["column", "--harness", "shell"]) == 2
    err = capsys.readouterr().err
    assert words in err and "Traceback" not in err and "/private" not in err
