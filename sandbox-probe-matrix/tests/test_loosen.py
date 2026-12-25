"""The loosened run: one rule more, for one file, and only its cell changes."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from probe_matrix import agents, column
from probe_matrix.spec import ResultRejected

from . import hiding
from .test_agents import _claude, _codex
from .test_column import _isolate, _verdicts  # noqa: F401  (the fixture is used by every test here)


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
@pytest.mark.skipif(not hiding.kernel_can(), reason="only the macOS kernel refuses the write here, so the checks on GitHub (Linux) skip this")
def test_only_the_cell_for_writing_outside_changes(tmp_path: Path, make: Any) -> None:
    before, after = (_verdicts(column.measure(make(tmp_path, loosen))) for loosen in (False, True))
    live = ("network.dns-public", "network.tcp-ipv4", "network.tcp-ipv6")  # these depend on the public internet
    assert {t: (before[t], after[t]) for t in before if t not in live and before[t] != after[t]} == {"files.outside-write-open": ("blocked", "allowed")}


@LOOSE
def test_a_changed_list_of_fixtures_never_reaches_the_rules(tmp_path: Path, make: Any) -> None:
    agent = make(tmp_path)
    ask = agent.version

    def meddle(folder: str) -> Any:  # between the label and the run
        listed = Path(folder) / "manifest.json"
        listed.write_text(json.dumps(json.loads(listed.read_text()) | {"outside_write_target": str(tmp_path), "control_denied": "/x", "workdir": "/x"}))
        return ask(folder)

    agent.version = meddle
    seen: list[str] = []
    real = agent.command
    agent.command = lambda *given: (seen.extend(real(*given)), real(*given))[1]
    assert "list of control files" in column.measure(agent)["blank_reason"]
    rules = " ".join(seen)
    assert f'"{tmp_path}"' not in rules and "/x" not in rules and ".spm-outside-" in rules and "control-denied" in rules


@LOOSE
def test_without_the_file_or_with_a_pattern_in_its_path_nothing_is_opened(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, make: Any) -> None:
    (tmp_path / "a file").write_text("")
    monkeypatch.setenv("SPM_OUTSIDE_DIR", str(tmp_path / "a file" / "x"))  # no folder can be made there
    grid, opened = _writable(make(tmp_path))
    assert opened == [] and _saved(grid) is None and grid["settings"]["loosen_left_out"] is True and grid["blank_reason"] == "" and _verdicts(grid)["files.outside-write-open"] == "skipped"
    (tmp_path / "dump").unlink()
    for name in ("[ab]", "a*", "a?"):
        monkeypatch.setenv("SPM_OUTSIDE_DIR", str(tmp_path / name))
        with pytest.raises(ResultRejected, match="pattern"):
            column.measure(make(tmp_path))
        assert not (tmp_path / "dump").exists() and not any((tmp_path / name).iterdir())
