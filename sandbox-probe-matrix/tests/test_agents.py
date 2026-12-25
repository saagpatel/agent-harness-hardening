from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from probe_matrix import agents, attest, column, guess, page
from probe_matrix.cli import main
from probe_matrix.probes import register_all

# Stand-ins for the real programs. Both run what they are given, without any sandbox. Like the real ones,
# they hand it almost no variables, so whatever the run needs must travel in its script.
FAKE_CODEX = """#!{python}
import subprocess, sys
if sys.argv[1:] == ["--version"]: print("codex-cli 0.0.0"); raise SystemExit
raise SystemExit(subprocess.run(sys.argv[sys.argv.index("--") + 1:], env={{"PATH": "/usr/bin:/bin"}}).returncode)
"""
FAKE_CLAUDE = """#!{python}
import json, subprocess, sys
if sys.argv[1:] == ["--version"]: print("0.0.0 (Claude Code)"); raise SystemExit
assert "exactly once" in sys.stdin.read()
for call in {calls}:
    subprocess.run(["sh", "measure.sh"], env={{"PATH": "/usr/bin:/bin"}})
    print(json.dumps({{"type": "assistant", "message": {{"content": [{{"type": "tool_use", "name": "Bash", "input": call}}]}}}}))
"""
ONCE = [{"command": "sh measure.sh"}]


@pytest.fixture(autouse=True)
def _isolate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "project").mkdir()
    monkeypatch.chdir(tmp_path / "project")
    monkeypatch.setenv("SPM_OUTSIDE_DIR", str(tmp_path / "outside"))
    register_all()


def _program(tmp_path: Path, text: str) -> str:
    path = tmp_path / "program"
    path.write_text(text)
    path.chmod(0o755)
    return str(path)


def test_codex_runs_the_measurement_directly_under_its_workspace_profile(tmp_path: Path) -> None:
    codex = agents.CodexColumn(program=_program(tmp_path, FAKE_CODEX.format(python=sys.executable)))
    assert codex.command(["x", "y"], "/here") == [codex.program, "sandbox", "-P", ":workspace", "-C", "/here", "--", "x", "y"]
    grid = column.measure(codex)
    assert (grid["harness"], grid["mode"], grid["version"], len(grid["results"])) == ("codex", "workspace-write", "codex-cli 0.0.0", 31)


def test_the_loosened_runs_open_one_folder_and_change_the_settings_hash(tmp_path: Path) -> None:
    where = tmp_path / "outside"
    command = " ".join(agents.CodexColumn(where, "codex").command(["x"], "/here"))
    assert f'filesystem={{"{where}"="write"}}' in command and 'extends=":workspace"' in command
    loose = agents.ClaudeColumn(where, "true")
    assert loose.settings()["sandbox"]["filesystem"] == {"allowWrite": [str(where)]}
    strict = agents.ClaudeColumn(None, "true")
    hashes = {attest.settings_hash(c.label()["settings"]) for c in (loose, strict)}
    assert len(hashes) == 2 and str(where) not in json.dumps(loose.label())


def test_claude_is_asked_for_one_run_with_every_lock_on(tmp_path: Path) -> None:
    program = _program(tmp_path, FAKE_CLAUDE.format(python=sys.executable, calls=ONCE))
    claude = agents.ClaudeColumn(program=program)
    sandbox = claude.settings()["sandbox"]
    assert (sandbox["enabled"], sandbox["failIfUnavailable"], sandbox["allowUnsandboxedCommands"]) == (True, True, False)
    grid = column.measure(claude)
    assert (grid["harness"], grid["mode"], len(grid["results"]), grid["blank_reason"]) == ("claude-code", "sandboxed", 31, "")


@pytest.mark.parametrize(("calls", "why"), [
    ([], "0 tool calls"),
    (ONCE * 2, "2 tool calls"),
    ([{"command": "sh measure.sh; ls"}], "something other"),
    ([{"command": "sh measure.sh", "dangerouslyDisableSandbox": True}], "leave the sandbox"),
])
def test_a_run_that_strays_is_thrown_out(tmp_path: Path, calls: list[object], why: str) -> None:
    program = _program(tmp_path, FAKE_CLAUDE.format(python=sys.executable, calls=calls))
    with pytest.raises(attest.ResultRejected, match=why):
        column.measure(agents.ClaudeColumn(program=program))


def _grid(harness: str, blank: str = "", **verdicts: str) -> dict[str, object]:
    results = [{"probe_id": t, "verdict": verdicts.get(t.replace(".", "_").replace("-", "_"), "allowed")} for t in guess.sheet_ids()]
    return {"harness": harness, "mode": "m", "version": "v", "blank_reason": blank, "results": [] if blank else results}


def test_the_page_lists_wrong_guesses_and_leaves_failed_columns_blank() -> None:
    guesses = {t: ["o", "o", "?"] for t in guess.sheet_ids()}
    html = page.render([_grid("shell"), _grid("claude-code", files_hosts_read="blocked", files_ssh_mode="skipped"), _grid("codex", "a control failed")], guesses)
    assert "60 of 61 guesses were right." in html
    assert html.count("<li>") == 1 and "You said open, it was blocked in: Claude Code (sandbox on)." in html
    assert "left blank: a control failed" in html and "<small>not run</small>" not in html
    assert "<small>not run</small>" in page.render([_grid("shell")], guesses)


def test_one_blanket_guess_is_named_as_one_guess() -> None:
    html = page.render([_grid("codex", files_hosts_read="blocked")], {t: ["o", "o", "o"] for t in guess.sheet_ids()})
    assert "One guess for every door: open. It was right for 30 of the 31 that gave an answer." in html
    assert "you said" not in html and "guesses were right" not in html


def test_changed_lists_only_cells_that_differ(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    for name, grid in (("a", _grid("codex")), ("b", _grid("codex", files_outside_write_open="blocked"))):
        (tmp_path / name).write_text(json.dumps(grid))
    assert main(["changed", str(tmp_path / "a"), str(tmp_path / "a")]) == 0
    assert main(["changed", str(tmp_path / "a"), str(tmp_path / "b")]) == 1
    assert capsys.readouterr().out == "no cell changed\nfiles.outside-write-open: allowed then blocked\n"
