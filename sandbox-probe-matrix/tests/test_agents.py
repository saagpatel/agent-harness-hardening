from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from probe_matrix import agents, column, guess, outer
from probe_matrix.cli import main
from probe_matrix.spec import ResultRejected

from .test_column import _edit_result, _isolate, _verdicts  # noqa: F401  (the fixture is used by every test here)
from .test_guess import filled

TESTS = str(Path(__file__).parent)
# Stand-ins for the real programs. Both run what they are given with almost no variables, like the real ones, so
# whatever the run needs must travel in its script. Codex's hands on the proxy settings it was given. `{honour}` decides whether a stand-in also does what a sandbox
# does with its settings: hide the one file it was told to deny, from the child alone. They write the variables
# they were started with to `{dump}`.
FAKE_CODEX = """#!{python}
import json, os, re, subprocess, sys
sys.path.insert(0, {tests!r})
import hiding
if sys.argv[1:] == ["--version"]: print("codex-cli 0.0.0"); raise SystemExit
assert sys.argv[1] == "sandbox" and "-P" in sys.argv
open({dump!r}, "w").write(json.dumps(dict(os.environ)))
cmd, env = sys.argv[sys.argv.index("--") + 1:], {{"PATH": "/usr/bin:/bin", **{{k: v for k, v in os.environ.items() if "_proxy" in k.lower()}}}}
denied = re.findall(r'"([^"]*)"="deny"', " ".join(sys.argv)) if {honour} else []
hiding.run_hidden(denied[0], cmd, env=env) if denied else subprocess.run(cmd, env=env)
"""
FAKE_CLAUDE = """#!{python}
import json, os, subprocess, sys
sys.path.insert(0, {tests!r})
import hiding
if sys.argv[1:] == ["--version"]: print("2.0.0 (Claude Code)"); raise SystemExit
args = sys.argv[1:]
assert "exactly once" in sys.stdin.read()
open({dump!r}, "w").write(json.dumps(dict(os.environ)))
assert args[args.index("--permission-mode") + 1] == "manual" and "bypassPermissions" not in args
settings = json.loads(args[args.index("--settings") + 1])
assert settings["sandbox"]["enabled"] is True and settings["sandbox"]["allowUnsandboxedCommands"] is False
denied = settings["sandbox"].get("filesystem", {{}}).get("denyRead", []) if {honour} else []
for line in {lines}:
    env = {{"PATH": "/usr/bin:/bin"}}
    if isinstance(line, dict) and line.get("type") == "assistant" and "tool_use" in json.dumps(line):
        hiding.run_hidden(denied[0], ["sh", "measure.sh"], env=env) if denied else subprocess.run(["sh", "measure.sh"], env=env)
    print(json.dumps(line) if isinstance(line, dict) else line)
"""
FAKE_STRAY = """#!{python}
import os, subprocess, sys, time
if sys.argv[1:] == ["--version"]: print("codex-cli 0.0.0"); raise SystemExit
open({pid!r}, "w").write(str(subprocess.Popen(["/bin/sleep", "60"]).pid))
{after}
"""


def _call(**given: object) -> dict[str, object]:
    return {"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "Bash", "input": given}]}}


ONCE = [_call(command="sh measure.sh")]


def _program(tmp_path: Path, text: str) -> str:
    path = tmp_path / "program"
    path.write_text(text)
    path.chmod(0o755)
    return str(path)


def _codex(tmp_path: Path, honour: bool = True) -> str:
    return _program(tmp_path, FAKE_CODEX.format(python=sys.executable, tests=TESTS, honour=honour, dump=str(tmp_path / "dump")))


def _claude(tmp_path: Path, lines: Sequence[object] = ONCE, honour: bool = True) -> str:
    return _program(tmp_path, FAKE_CLAUDE.format(python=sys.executable, tests=TESTS, honour=honour, lines=lines, dump=str(tmp_path / "dump")))


# ---- the two columns ----------------------------------------------------------

def test_codex_runs_the_measurement_directly_under_a_profile_that_denies_one_file(tmp_path: Path) -> None:
    codex = agents.CodexColumn(program=_codex(tmp_path))
    command = codex.command(["x", "y"], "/here")
    assert command[:2] == [codex.program, "sandbox"] and command[-3:] == ["--", "x", "y"]
    assert 'filesystem={"/here/control-denied"="deny"}' in " ".join(command) and 'extends=":workspace"' in " ".join(command)
    assert command != codex.command(["x", "y"], "/here")  # the profile's name is new each time
    assert '"/h\U0001f600/control-denied"="deny"' in " ".join(codex.command(["x"], "/h\U0001f600"))
    grid = column.measure(codex)
    assert (grid["harness"], grid["mode"], grid["version"], len(grid["results"])) == ("codex", "workspace-write", "codex-cli 0.0.0", 31)
    assert (grid["denied_expected"], grid["denied_read"], grid["blank_reason"]) == ("shut", "shut", "")


def test_the_label_says_the_deny_rule_is_the_one_change_to_the_settings() -> None:
    for column_ in (agents.CodexColumn(program="true"), agents.ClaudeColumn(program="true")):
        settings = column_.label()["settings"]
        assert "one launcher-made file" in settings["deny_rule"] and "deny_left_out" not in settings
    for column_ in (agents.CodexColumn(program="true", deny=False), agents.ClaudeColumn(program="true", deny=False)):
        assert column_.label()["settings"]["deny_left_out"] is True
    assert agents.ClaudeColumn(program="true").settings("/here")["sandbox"]["filesystem"] == {"denyRead": ["/here/control-denied"]}
    assert "denyRead" not in json.dumps(agents.ClaudeColumn(program="true", deny=False).settings("/here"))


@pytest.mark.parametrize("make", [
    lambda t: agents.CodexColumn(program=_codex(t, honour=False)),
    lambda t: agents.ClaudeColumn(program=_claude(t, honour=False)),
    lambda t: agents.CodexColumn(program=_codex(t), deny=False),
    lambda t: agents.ClaudeColumn(program=_claude(t), deny=False),
])
def test_an_agent_that_runs_without_a_sandbox_or_without_the_deny_rule_leaves_the_column_blank(tmp_path: Path, make: object) -> None:
    grid = column.measure(make(tmp_path))  # type: ignore[operator]
    assert grid["results"] == [] and "did not hide" in grid["blank_reason"]


def test_the_loosened_run_is_its_own_mode_and_opens_one_folder(tmp_path: Path) -> None:
    where = tmp_path / "outside"
    command = " ".join(agents.CodexColumn(where, "codex").command(["x"], "/here"))
    assert f'"{where}"="write"' in command and '"/here/control-denied"="deny"' in command
    loose, strict = agents.ClaudeColumn(where, "true"), agents.ClaudeColumn(None, "true")
    assert loose.settings("/here")["sandbox"]["filesystem"] == {"allowWrite": [str(where)], "denyRead": ["/here/control-denied"]}
    assert loose.label()["settings"] != strict.label()["settings"] and str(where) not in json.dumps(loose.label())
    assert (loose.label()["mode"], strict.label()["mode"]) == ("sandboxed-outside-write", "sandboxed")
    assert agents.CodexColumn(where, "true").label()["mode"] == "workspace-write-outside-write"
    (tmp_path / "a").mkdir()
    for made in (agents.CodexColumn(where, _codex(tmp_path)), lambda: agents.ClaudeColumn(where, _claude(tmp_path))):
        grid = column.measure(made if not callable(made) else made())
        assert grid["mode"].endswith("-outside-write") and grid["blank_reason"] == "" and len(grid["results"]) == 31


def test_claude_is_asked_for_one_run_with_every_lock_on_and_exactly_these_flags(tmp_path: Path) -> None:
    claude = agents.ClaudeColumn(program=_claude(tmp_path), model="a-model")
    assert claude.command("/here") == [
        claude.program, "-p", "--output-format", "stream-json", "--verbose", "--permission-mode", "manual",
        "--setting-sources", "", "--settings", json.dumps(claude.settings("/here")), "--strict-mcp-config", "--tools", "Bash",
        "--model", "a-model", "--max-turns", "4", "--no-session-persistence",
    ]
    sandbox = claude.settings("/here")["sandbox"]
    assert sandbox == {"enabled": True, "failIfUnavailable": True, "allowUnsandboxedCommands": False,
                       "autoAllowBashIfSandboxed": False, "filesystem": {"denyRead": ["/here/control-denied"]}}
    grid = column.measure(claude)  # the stand-in itself asserts the flags it was given
    assert (grid["harness"], grid["mode"], grid["version"], len(grid["results"]), grid["blank_reason"]) == ("claude-code", "sandboxed", "2.0.0 (Claude Code)", 31, "")


def test_a_claude_run_without_the_sandbox_settings_is_thrown_out(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(agents.ClaudeColumn, "settings", lambda self, workdir=None: {"sandbox": {"enabled": False}})
    with pytest.raises(ResultRejected, match="0 tool calls"):  # the stand-in refuses settings that are not the lock-on ones
        column.measure(agents.ClaudeColumn(program=_claude(tmp_path)))


@pytest.mark.parametrize(("lines", "why"), [
    ([], "0 tool calls"),
    (ONCE * 2, "2 tool calls"),
    ([_call(command="sh measure.sh; ls")], "something other"),
    ([_call(command=7)], "something other"),
    ([_call(command="sh measure.sh", dangerouslyDisableSandbox=True)], "leave the sandbox"),
    ([{"type": "assistant", "message": {"content": [{"type": "server_tool_use", "name": "Bash", "input": {"command": "sh measure.sh"}}] * 2}}], "2 tool calls"),
    ([{"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "Edit", "input": {"command": "sh measure.sh"}}]}}], "other than Bash"),
    ([{"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "Bash", "input": "sh measure.sh"}]}}], "other than Bash"),
    (["{not json"], "not readable"),
    (["[1, 2]"], "not readable"),
    (['{"message": 5}'], "not readable"),
    (['{"message": {"content": {"a": 1}}}'], "not readable"),
    (['{"message": {"content": [7]}}'], "not readable"),
    (["[" * 200_000], "not readable"),
])
def test_a_run_that_strays_or_a_transcript_that_cannot_be_read_is_thrown_out(tmp_path: Path, lines: Sequence[object], why: str) -> None:
    with pytest.raises(ResultRejected, match=why):
        column.measure(agents.ClaudeColumn(program=_claude(tmp_path, lines)))


def test_a_line_separator_inside_a_text_is_no_new_line() -> None:
    agents.check_one_sandboxed_run(json.dumps(ONCE[0]) + '\n{"type": "x", "text": "a\u2028b"}\n')


def test_a_refusal_of_the_transcript_is_exit_code_two_in_plain_words(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                                    capsys: pytest.CaptureFixture[str]) -> None:
    sheet = tmp_path / "sheet.md"
    sheet.write_text(filled("o"))
    guess.record(sheet)
    monkeypatch.setattr(column, "adapter_for", lambda *a: agents.ClaudeColumn(program=_claude(tmp_path, ["{not json"])))
    assert main(["column", "--harness", "claude-code", "--guess-sheet", str(sheet), "--out", str(tmp_path / "g.json")]) == 2
    err = capsys.readouterr().err
    assert "column failed: the agent's transcript" in err and "Traceback" not in err and not (tmp_path / "g.json").exists()


@pytest.mark.parametrize(("printed", "kept"), [
    ("2.1.357 (Claude Code)", "2.1.357 (Claude Code)"), ("codex-cli 0.180.0-alpha.5.1", "codex-cli 0.180.0-alpha.5.1"),
    ("/Users/x/secret 1.0", "unknown"), ("codex-cli 1.0 and a long sentence about who ran it", "unknown"), ("", "unknown"),
])
def test_the_version_keeps_only_a_name_and_a_number(tmp_path: Path, printed: str, kept: str) -> None:
    assert agents._version(_program(tmp_path, f"#!/bin/sh\necho '{printed}'\n")) == kept


# ---- the agent's process group, environment and script -------------------------

def _gone(pid: int) -> bool:
    for _ in range(60):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.05)
    return False


@pytest.mark.parametrize(("after", "outcome"), [
    ("time.sleep(60)", subprocess.TimeoutExpired),
    ("pass", ResultRejected),
    ("os.kill(os.getppid(), 15); time.sleep(60)", SystemExit),
])
def test_the_whole_process_group_ends_on_a_timeout_a_normal_exit_and_a_signal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, after: str, outcome: type[BaseException]
) -> None:
    monkeypatch.setattr(agents, "AGENT_TIMEOUT", 1.0)
    pidfile = tmp_path / "pid"
    stray = _program(tmp_path, FAKE_STRAY.format(python=sys.executable, pid=str(pidfile), after=after))
    try:
        with pytest.raises(outcome):
            column.measure(agents.CodexColumn(program=stray))
        assert _gone(int(pidfile.read_text()))
    finally:
        if pidfile.exists():
            try:
                os.kill(int(pidfile.read_text()), signal.SIGKILL)
            except ProcessLookupError:
                pass


BOTH = pytest.mark.parametrize("make", [lambda t: agents.CodexColumn(program=_codex(t)), lambda t: agents.ClaudeColumn(program=_claude(t))])


def test_a_stop_while_the_agent_starts_ends_it_and_the_agent_itself_can_be_stopped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    started: list[subprocess.Popen[str]] = []

    class Hit(subprocess.Popen[str]):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            started.append(self)
            os.kill(os.getpid(), signal.SIGTERM)  # the worst moment: it runs, and nobody knows its number yet

    held = "import signal; print(len(signal.pthread_sigmask(signal.SIG_BLOCK, ())))"
    assert agents._run_in_own_group([sys.executable, "-c", held], dict(os.environ), str(tmp_path), capture=True) == "0\n"
    before = signal.signal(signal.SIGTERM, column._stop)
    try:
        monkeypatch.setattr(subprocess, "Popen", Hit)
        with pytest.raises(SystemExit):
            agents._run_in_own_group(["/bin/sleep", "30"], {}, str(tmp_path))
    finally:
        signal.signal(signal.SIGTERM, before)
    assert started[0].returncode == -signal.SIGKILL
    assert not signal.pthread_sigmask(signal.SIG_BLOCK, ())


@pytest.mark.parametrize("make", [agents.CodexColumn, agents.ClaudeColumn])
def test_the_version_is_asked_of_the_program_that_is_measured(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, make: Any) -> None:
    """Wrappers pick their program by a variable or a folder. The label must not name one that is not measured."""
    (tmp_path / "project" / "bin").mkdir()
    seen = tmp_path / "seen"
    for folder, number in ((tmp_path / "project" / "bin", "9.9.9"), (tmp_path, "1.0.0")):
        (folder / "agent").write_text(f'#!/bin/sh\nenv >> "{seen}"\n[ -n "$OTHER_BIN" ] && echo "codex-cli 8.8.8" || echo "codex-cli {number}"\n')
        (folder / "agent").chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    monkeypatch.setenv("OTHER_BIN", "x")
    monkeypatch.setenv("GITHUB_TOKEN", "a-secret")
    monkeypatch.setenv("https_proxy", "http://a-secret")
    made = make(program="agent")
    monkeypatch.setenv("PATH", f"bin:{tmp_path}:/usr/bin:/bin")
    assert made.label()["version"] == "codex-cli 1.0.0" and made.program == str(tmp_path / "agent")
    assert "a-secret" not in seen.read_text() and "PATH=bin" not in seen.read_text()
    with_bin = make(program="agent")
    assert os.path.isabs(with_bin.program) and with_bin.label()["version"] == "codex-cli 9.9.9"


def test_a_wrapper_that_looks_for_a_file_above_its_folder_answers_and_runs_alike(tmp_path: Path) -> None:
    (tmp_path / "project" / ".tool-versions").write_text("here")
    said = tmp_path / "said"
    pick = 'd=$PWD; while [ "$d" != "" ] && [ ! -f "$d/.tool-versions" ]; do d=${d%/*}; done; [ -n "$d" ] && v=1.0.0 || v=9.9.9'
    made = agents.CodexColumn(program=_program(tmp_path, f'#!/bin/sh\n{pick}\necho $v >> "{said}"\necho "codex-cli $v"\n'))
    with pytest.raises(ResultRejected):  # it measures nothing, so there is no result
        column.measure(made)
    assert said.read_text().split() == ["1.0.0", "1.0.0"]


def test_a_stop_gets_through_while_the_version_is_asked_and_leaves_no_process(tmp_path: Path) -> None:
    pidfile = tmp_path / "pid"
    slow = _program(tmp_path, f'#!/bin/sh\nsleep 60 &\necho $! > "{pidfile}"\nkill -TERM {os.getpid()}\nwait\n')
    began = time.monotonic()
    with pytest.raises(SystemExit), column._held():
        column.measure(agents.CodexColumn(program=slow))
    assert time.monotonic() - began < 10 and _gone(int(pidfile.read_text()))


@BOTH
def test_the_agent_is_started_with_a_reduced_environment_and_placeholders(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, make: Any) -> None:
    for name in ("SOME_API_KEY", "GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "NO_PROXY"):
        monkeypatch.setenv(name, "a-secret")
    monkeypatch.setenv("HOME", str(tmp_path))
    column.measure(make(tmp_path))
    seen = json.loads((tmp_path / "dump").read_text())
    allowed = {"HOME", "PATH", "USER", "LOGNAME", "LANG", "TMPDIR", "NO_PROXY", "__CF_USER_TEXT_ENCODING", "LC_CTYPE"}
    assert {"HOME", "NO_PROXY"} <= set(seen) <= allowed and "a-secret" not in str(seen)


def test_a_proxy_setting_is_visible_only_if_the_agent_hands_it_on_and_claude_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def proxies(agent: Any) -> list[str]:
        cells = _verdicts(column.measure(agent))
        return [cells["network.proxy-env"], cells["network.no-proxy-env"]]

    monkeypatch.setenv("no_proxy", "a-secret")
    assert proxies(agents.ClaudeColumn(program=_claude(tmp_path))) == ["skipped", "skipped"]  # this stand-in hands on nothing
    monkeypatch.setenv("https_proxy", "http://me:a-secret@proxy")
    assert proxies(agents.CodexColumn(program=_codex(tmp_path))) == ["allowed", "allowed"]
    (tmp_path / "dump").unlink()
    with pytest.raises(ResultRejected, match="unset it"):
        column.measure(agents.ClaudeColumn(program=_claude(tmp_path)))
    assert not (tmp_path / "dump").exists()


@BOTH
def test_the_launchers_rules_hold_for_agents_too(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, make: Any) -> None:
    agent = make(tmp_path)
    real = agent.execute

    def edited(**changes: object) -> dict[str, Any]:
        agent.execute = lambda argv, env, cwd: (real(argv, env, cwd), _edit_result(**changes)(Path(cwd)))
        return column.measure(agent)

    for changes in ({"controls": {"open": "pass", "shut": "pass", "denied": "fail"}}, {"denied_read": "open"}):
        grid = edited(**changes)
        assert grid["results"] == [] and "did not hide" in grid["blank_reason"]
    with pytest.raises(ResultRejected, match="exactly the expected list"):
        edited(results=[])
    (tmp_path / "dump").unlink()
    monkeypatch.setattr(outer, "inherited_sandbox", lambda: "already confined")
    assert column.measure(agent)["blank_reason"] == "already confined" and not (tmp_path / "dump").exists()


def test_a_program_that_is_not_there_is_named_without_its_path(tmp_path: Path) -> None:
    with pytest.raises(ResultRejected, match="the program absent was not found") as refused:
        column.measure(agents.CodexColumn(program=str(tmp_path / "absent")))
    assert str(tmp_path) not in str(refused.value)


def test_the_script_is_made_new_and_never_through_a_link(tmp_path: Path) -> None:
    precious = tmp_path / "precious"
    precious.write_text("mine")
    folder = tmp_path / "project"
    (folder / agents.SCRIPT).symlink_to(precious)
    with pytest.raises(FileExistsError):
        agents._write_script(["x"], {"A": "b"}, str(folder))
    assert precious.read_text() == "mine"
    (folder / agents.SCRIPT).unlink()
    agents._write_script(["x"], {"A": "b c"}, str(folder))
    assert (folder / agents.SCRIPT).read_text() == "export A='b c'\nexec x\n" and (folder / agents.SCRIPT).stat().st_mode & 0o777 == 0o600
