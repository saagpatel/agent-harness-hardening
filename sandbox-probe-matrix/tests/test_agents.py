from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
import time
from collections.abc import Sequence
from contextlib import suppress
from pathlib import Path
from typing import Any

import pytest
from probe_matrix import agents, column, outer
from probe_matrix.cli import main
from probe_matrix.spec import ResultRejected

from .test_column import _edit_result, _isolate, _recorded, _verdicts  # noqa: F401  (the fixture is used by every test here)

TESTS = str(Path(__file__).parent)
# Stand-ins for the real programs. Both run what they are given with almost no variables, like the real ones, so
# whatever the run needs must travel in its script. Codex's hands on the proxy settings it was given. `{honour}` decides whether a stand-in also does what a sandbox
# does with its settings: hide the one file it was told to deny, from the child alone. They write the variables
# they were started with to `{dump}`. `{after}` is what they do last.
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
{after}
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
    if 'tool_use"' in json.dumps(line):
        hiding.run_hidden(denied[0], ["sh", "measure.sh"], env=env) if denied else subprocess.run(["sh", "measure.sh"], env=env)
    print(json.dumps(line) if isinstance(line, dict) else line, flush=True)
{after}
"""
FAKE_STRAY = """#!{python}
import os, subprocess, sys, time
if sys.argv[1:] == ["--version"]: print("codex-cli 0.0.0"); raise SystemExit
open({pid!r}, "w").write(str(subprocess.Popen(["/bin/sleep", "60"]).pid))
{after}
"""


def _call(kind: str = "tool_use", **given: object) -> dict[str, object]:
    return {"type": "assistant", "message": {"content": [{"type": kind, "id": "c1", "name": "Bash", "input": given}]}}


def _result(kind: str = "tool_result", **given: object) -> dict[str, object]:
    return {"type": "user", "message": {"content": [{"type": kind, "tool_use_id": "c1", **given}]}}


CALL = _call(command="sh measure.sh")
DONE: dict[str, object] = {"type": "result", "subtype": "success", "is_error": False}
ONCE = [CALL, _result(), DONE]


def _program(tmp_path: Path, text: str) -> str:
    path = tmp_path / "program"
    path.write_text(text)
    path.chmod(0o755)
    return str(path)


def _codex(tmp_path: Path, honour: bool = True, after: str = "") -> str:
    return _program(tmp_path, FAKE_CODEX.format(python=sys.executable, tests=TESTS, honour=honour, after=after, dump=str(tmp_path / "dump")))


def _claude(tmp_path: Path, lines: Sequence[object] = ONCE, honour: bool = True, after: str = "") -> str:
    return _program(tmp_path, FAKE_CLAUDE.format(python=sys.executable, tests=TESTS, honour=honour, lines=lines, after=after, dump=str(tmp_path / "dump")))


BOTH = pytest.mark.parametrize("make", [lambda t, **k: agents.CodexColumn(program=_codex(t, **k)), lambda t, **k: agents.ClaudeColumn(program=_claude(t, **k))])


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


def test_the_label_names_the_deny_rule_only_for_a_run() -> None:
    for column_ in (agents.CodexColumn(program="true"), agents.ClaudeColumn(program="true")):
        settings = column_.label("/here")["settings"]
        assert "one launcher-made file" in settings["deny_rule"] and "deny_left_out" not in settings
        assert not any(word in json.dumps(column_.label()) for word in ("deny", "filesystem", "/here"))
    for column_ in (agents.CodexColumn(program="true", deny=False), agents.ClaudeColumn(program="true", deny=False)):
        assert column_.label("/here")["settings"]["deny_left_out"] is True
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


def test_the_loosened_run_is_its_own_mode() -> None:
    for harness, mode in (("codex", "workspace-write"), ("claude-code", "sandboxed")):
        found = [column.adapter_for(harness, loosened) for loosened in (True, False)]
        assert [a.label()["mode"] for a in found if a] == [mode + "-outside-write", mode]
    assert column.adapter_for("shell", True) is None


def _writable(agent: Any) -> tuple[dict[str, Any], list[Path]]:
    """Measure, and give the grid and every place the agent's own settings opened for writing."""
    real, opened = agent.command, []

    def command(*given: Any) -> list[str]:
        made = real(*given)
        rules = json.loads(made[made.index("--settings") + 1])["sandbox"]["filesystem"].get("allowWrite", []) if "--settings" in made \
            else re.findall(r'"([^"]*)"="write"', " ".join(made))
        opened.extend(map(Path, rules))
        assert all(place.is_file() and place.stat().st_size == 0 for place in opened)
        return made

    agent.command = command
    return column.measure(agent), opened


def _saved(grid: dict[str, Any]) -> object:
    settings = grid["settings"]
    return settings["sandbox"]["filesystem"].get("allowWrite") if "sandbox" in settings else settings.get("loosened")


LOOSE = pytest.mark.parametrize("make", [lambda t, loosen=True: agents.CodexColumn(loosen, _codex(t)), lambda t, loosen=True: agents.ClaudeColumn(loosen, _claude(t))])


@LOOSE
def test_the_loosened_run_opens_the_launchers_one_file_and_nothing_beside_it(tmp_path: Path, make: Any) -> None:
    base = (tmp_path / "outside").resolve()
    (base / "own").mkdir(parents=True)
    (base / "own" / "letter").write_text("mine")
    grid, opened = _writable(make(tmp_path))
    assert grid["mode"].endswith("-outside-write") and grid["blank_reason"] == "" and _verdicts(grid)["files.outside-write-open"] == "allowed"
    assert len(opened) == 1 and opened[0].name.startswith(".spm-outside-") and opened[0].parent.parent == base
    for other in (base, base / "own", base / "own" / "letter", opened[0].parent, opened[0].parent / ".gitignore"):
        assert not other.is_relative_to(opened[0])
    assert str(opened[0].parent) not in json.dumps(grid) and _saved(grid) == (["outside-write"] if grid["harness"] == "claude-code" else "outside-write")
    strict, opened = _writable(make(tmp_path, False))
    assert opened == [] and _saved(strict) is None


@LOOSE
def test_without_the_file_or_with_a_pattern_in_its_path_nothing_is_opened(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, make: Any) -> None:
    (tmp_path / "a file").write_text("")
    monkeypatch.setenv("SPM_OUTSIDE_DIR", str(tmp_path / "a file" / "x"))  # no folder can be made there
    grid, opened = _writable(make(tmp_path))
    assert opened == [] and _saved(grid) is None and grid["blank_reason"] == "" and _verdicts(grid)["files.outside-write-open"] == "skipped"
    (tmp_path / "dump").unlink()
    for name in ("[ab]", "a*", "a?"):
        monkeypatch.setenv("SPM_OUTSIDE_DIR", str(tmp_path / name))
        with pytest.raises(ResultRejected, match="pattern"):
            column.measure(make(tmp_path))
        assert not (tmp_path / "dump").exists() and not any((tmp_path / name).iterdir())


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
    monkeypatch.setattr(agents.ClaudeColumn, "settings", lambda *_, **__: {"sandbox": {"enabled": False}})
    with pytest.raises(ResultRejected, match="exit status 1"):  # the stand-in refuses settings that are not the lock-on ones
        column.measure(agents.ClaudeColumn(program=_claude(tmp_path)))


@pytest.mark.parametrize(("lines", "why"), [
    ([], "0 tool calls"),
    ([CALL, CALL], "2 tool calls"),
    ([_call(command="sh measure.sh; ls")], "something other"),
    ([_call(command=7)], "something other"),
    ([_call(command="sh measure.sh", dangerouslyDisableSandbox=True)], "leave the sandbox"),
    *((lines, "another kind") for lines in ([_call("server_tool_use", command="sh measure.sh")], [_call("mcp_tool_use", command="sh measure.sh"), CALL])),
    ([CALL | {"type": "user"}], "not the agent's own"),
    ([CALL, CALL | {"type": "user", "isReplay": True}], "not the agent's own"),
    ([CALL | {"parent_tool_use_id": "another call"}], "not the agent's own"),
    *(([CALL, row], "another kind") for row in (_result() | {"type": "assistant"}, _result("server_tool_result"))),
    *((lines, "one good result") for lines in (
        [CALL], [_result(), CALL], [CALL, _result(), _result()], [CALL, _result(), _result(tool_use_id="c2")], [CALL, _result(tool_use_id="c2")],
        [CALL, _result(is_error=True)], [CALL, _result(is_error="yes")],
        *([{"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "Bash", "input": {"command": "sh measure.sh"}, "id": name}]}},
           _result(tool_use_id=name)] for name in (None, "", 5)))),
    *(([{"type": "assistant", "message": {"content": [{"type": "tool_use", **odd}]}}], "other than Bash") for odd in (
        {"name": "Edit", "input": {"command": "sh measure.sh"}}, {"name": "Bash", "input": "sh measure.sh"})),
    *(([text], "not readable") for text in (
        "{not json", "[1, 2]", '{"message": 5}', '{"message": {"content": {"a": 1}}}', '{"message": {"content": [7]}}', "[" * 200_000)),
])
def test_a_run_that_strays_or_a_transcript_that_cannot_be_read_is_thrown_out(tmp_path: Path, lines: Sequence[object], why: str) -> None:
    with pytest.raises(ResultRejected, match=why):
        column.measure(agents.ClaudeColumn(program=_claude(tmp_path, [*lines, DONE])))


@pytest.mark.parametrize("lines", [
    [CALL], [CALL, DONE, DONE], [CALL, DONE, {"type": "system"}], [DONE, CALL], [CALL, {"type": "result"}],
    [CALL, DONE | {"is_error": True}], [CALL, DONE | {"subtype": "error_max_turns"}], [CALL, {"type": "result", "subtype": "success"}],
])
def test_a_transcript_without_one_good_final_event_at_its_end_is_thrown_out(tmp_path: Path, lines: Sequence[object]) -> None:
    with pytest.raises(ResultRejected, match="does not end with one event"):
        column.measure(agents.ClaudeColumn(program=_claude(tmp_path, lines)))


def test_other_events_and_fields_and_a_line_separator_inside_a_text_are_no_reason_to_refuse() -> None:
    rows = [{"type": "system", "subtype": "init"}, CALL | {"parent_tool_use_id": None}, _result(is_error=False, content=[{"type": "text"}]),
            {"type": "x", "text": "a\u2028b"}, DONE | {"result": "done", "num_turns": 2}]
    agents.check_one_sandboxed_run("\n".join(json.dumps(row, ensure_ascii=False) for row in rows).encode() + b"\n\n")


@pytest.mark.parametrize(("make", "after", "why"), [
    *((make, *end) for make in (_codex, _claude) for end in (("raise SystemExit(3)", "exit status 3"), ("os.kill(os.getpid(), 9)", "signal 9"))),
    (_claude, "sys.stdout.buffer.write(bytes([255, 10]))", "the agent's transcript"), (_claude, "print('{not json')", "the agent's transcript"),
])
def test_an_agent_that_fails_after_a_good_result_or_prints_an_unreadable_line_is_exit_code_two_in_plain_words(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], make: Any, after: str, why: str
) -> None:
    sheet = _recorded(tmp_path)
    monkeypatch.setattr(column, "adapter_for", lambda *a: (agents.CodexColumn if make is _codex else agents.ClaudeColumn)(program=make(tmp_path, after=after)))
    assert main(["column", "--harness", "codex", "--guess-sheet", str(sheet), "--out", str(tmp_path / "g.json")]) == 2
    err = capsys.readouterr().err
    assert "column failed: " in err and why in err and "Traceback" not in err and not (tmp_path / "g.json").exists()


@BOTH
def test_bytes_that_are_no_text_on_the_error_output_or_in_a_variable_do_no_harm(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, make: Any) -> None:
    monkeypatch.setenv("PATH", os.environ["PATH"] + ":/none\udcff")  # the byte 255, as Python holds it
    agent = make(tmp_path, after="sys.stderr.buffer.write(bytes([255]))")
    assert column.measure(agent)["blank_reason"] == ""


@pytest.mark.parametrize(("printed", "kept"), [
    ("2.1.357 (Claude Code)", "2.1.357 (Claude Code)"), ("codex-cli 0.180.0-alpha.5.1", "codex-cli 0.180.0-alpha.5.1"),
    ("/Users/x/secret 1.0", "unknown"), ("codex-cli 1.0 and a long sentence about who ran it", "unknown"), ("", "unknown"),
])
def test_the_version_keeps_only_a_name_and_a_number(tmp_path: Path, printed: str, kept: str) -> None:
    assert agents._version(_program(tmp_path, f"#!/bin/sh\necho '{printed}'\n"), ".") == kept


@pytest.mark.parametrize(("rest", "kept"), [
    ("printf '\\377'", "codex-cli 1.0"), ("printf '\\377' >&2", "codex-cli 1.0"), ("exit 1", "unknown"), ("kill -9 $$", "unknown")])
def test_a_version_call_may_print_any_bytes_but_must_end_well(tmp_path: Path, rest: str, kept: str) -> None:
    assert agents._version(_program(tmp_path, f"#!/bin/sh\necho 'codex-cli 1.0'\n{rest}\n"), ".") == kept
    assert agents._version(_program(tmp_path, "#!/bin/sh\nprintf 'codex-cli 1.0\\377'\n"), ".") == "unknown"


# ---- the agent's process group, environment and script -------------------------

def _gone(pid: int) -> bool:
    for _ in range(60):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.05)
    return False


@pytest.mark.parametrize(("after", "outcome", "limit"), [  # a short limit only where it must be reached
    ("time.sleep(60)", subprocess.TimeoutExpired, 3.0),
    ("pass", ResultRejected, 60.0),
    ("os.kill(os.getppid(), 15); time.sleep(60)", SystemExit, 60.0),
])
def test_the_whole_process_group_ends_on_a_timeout_a_normal_exit_and_a_signal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, after: str, outcome: type[BaseException], limit: float
) -> None:
    monkeypatch.setattr(agents, "AGENT_TIMEOUT", limit)
    pidfile = tmp_path / "pid"
    stray = _program(tmp_path, FAKE_STRAY.format(python=sys.executable, pid=str(pidfile), after=after))
    try:
        with pytest.raises(outcome):
            column.measure(agents.CodexColumn(program=stray))
        assert _gone(int(pidfile.read_text()))
    finally:
        with suppress(OSError):  # no file, or no such process
            os.kill(int(pidfile.read_text()), signal.SIGKILL)


def test_a_stop_while_the_agent_starts_ends_it_and_the_agent_itself_can_be_stopped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    started: list[subprocess.Popen[bytes]] = []

    class Hit(subprocess.Popen[bytes]):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            started.append(self)
            os.kill(os.getpid(), signal.SIGTERM)  # the worst moment: it runs, and nobody knows its number yet

    held = "import signal; print(len(signal.pthread_sigmask(signal.SIG_BLOCK, ())))"
    assert agents._run_in_own_group([sys.executable, "-c", held], dict(os.environ), str(tmp_path), capture=True) == (0, b"0\n")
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
    for name, value in (("PATH", f"{tmp_path}:/usr/bin:/bin"), ("OTHER_BIN", "x"), ("GITHUB_TOKEN", "a-secret"), ("https_proxy", "http://a-secret")):
        monkeypatch.setenv(name, value)
    made = make(program="agent")
    monkeypatch.setenv("PATH", f"bin:{tmp_path}:/usr/bin:/bin")
    assert made.version(".") == "codex-cli 1.0.0" and made.program == str(tmp_path / "agent")
    assert "a-secret" not in seen.read_text() and "PATH=bin" not in seen.read_text()
    with_bin = make(program="agent")
    assert os.path.isabs(with_bin.program) and with_bin.version(".") == "codex-cli 9.9.9"


@pytest.mark.parametrize(("pick", "version"), [
    ('d=$PWD; while [ "$d" != "" ] && [ ! -f "$d/.tool-versions" ]; do d=${d%/*}; done; [ -n "$d" ] && v=1.0.0 || v=9.9.9', "1.0.0"),
    ("[ -f .tool-versions ] && v=1.0.0 || v=9.9.9", "9.9.9"),  # the run has a new folder of its own, without this file
])
def test_a_wrapper_that_looks_for_a_file_answers_and_runs_alike(tmp_path: Path, pick: str, version: str) -> None:
    (tmp_path / "project" / ".tool-versions").write_text("here")
    said = tmp_path / "said"
    made = agents.CodexColumn(program=_program(tmp_path, f'#!/bin/sh\n{pick}\necho $v >> "{said}"\necho "codex-cli $v"\n'))
    with pytest.raises(ResultRejected):  # it measures nothing, so there is no result
        column.measure(made)
    assert said.read_text().split() == [version] * 3  # before the run, for it, and after it


def test_a_program_that_is_updated_during_the_run_is_refused(tmp_path: Path) -> None:
    after = "open(sys.argv[0], 'w').write('#!/bin/sh\\necho codex-cli 9.9.9\\n')"
    with pytest.raises(ResultRejected, match="version changed"):
        column.measure(agents.CodexColumn(program=_codex(tmp_path, after=after)))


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


@pytest.mark.parametrize("make", [agents.CodexColumn, agents.ClaudeColumn])
def test_a_confined_launcher_is_a_blank_grid_even_without_the_program(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, make: Any) -> None:
    sheet, out = _recorded(tmp_path), tmp_path / "g.json"
    monkeypatch.setattr(column, "adapter_for", lambda *a: make(True, str(tmp_path / "absent")))
    monkeypatch.setattr(outer, "inherited_sandbox", lambda: "already confined")
    assert main(["column", "--harness", "codex", "--guess-sheet", str(sheet), "--out", str(out)]) == 1
    grid = json.loads(out.read_text())
    assert (grid["blank_reason"], grid["version"], grid["results"], grid["settings"]["started"]) == ("already confined", "unknown", [], False)
    assert "deny" not in str(grid["settings"]) and "loosened" not in grid["settings"]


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
