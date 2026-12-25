"""Columns measured from inside real coding agents.

Codex can run a program directly under its own sandbox, so no prompt is involved. Claude Code has no such
command: the agent is asked to run one fixed script. Its words are never read. Only the signed result file
counts, and the run is thrown out unless the agent ran exactly that script, once, inside the sandbox.
"""

from __future__ import annotations

import json
import shlex
import subprocess
from pathlib import Path
from typing import Any

from probe_matrix.attest import ResultRejected

AGENT_TIMEOUT = 300.0
SCRIPT = "measure.sh"
LOOSENED = "outside-write"  # the one rule the loosened run opens


def _version(program: str) -> str:
    done = subprocess.run([program, "--version"], capture_output=True, text=True, timeout=30, check=False)
    return done.stdout.strip().splitlines()[0] if done.stdout.strip() else "unknown"


def _write_script(argv: list[str], env: dict[str, str], cwd: str) -> None:
    """Agents hand a program only the variables they choose, so the run's own values travel in the script."""
    exports = "".join(f"export {name}={shlex.quote(value)}\n" for name, value in env.items())
    script = Path(cwd) / SCRIPT
    script.write_text(f"{exports}exec {shlex.join(argv)}\n")
    script.chmod(0o600)


class CodexColumn:
    """`codex sandbox` with the built-in profile behind workspace-write."""

    def __init__(self, loosen: Path | None = None, program: str = "codex") -> None:
        self.loosen, self.program = loosen, program

    def label(self) -> dict[str, Any]:
        settings: dict[str, Any] = {"permission_profile": ":workspace", "started_by": "codex sandbox"}
        if self.loosen:
            settings["loosened"] = LOOSENED
        return {"harness": "codex", "mode": "workspace-write", "version": _version(self.program), "settings": settings}

    def command(self, argv: list[str], cwd: str) -> list[str]:
        if self.loosen is None:
            return [self.program, "sandbox", "-P", ":workspace", "-C", cwd, "--", *argv]
        rules = f'permissions.loosened={{extends=":workspace",filesystem={{{json.dumps(str(self.loosen))}="write"}}}}'
        return [self.program, "sandbox", "-c", rules, "-P", "loosened", "-C", cwd, "--", *argv]

    def execute(self, argv: list[str], env: dict[str, str], cwd: str) -> None:
        _write_script(argv, env, cwd)
        subprocess.run(self.command(["/bin/sh", SCRIPT], cwd), env=_agent_env(), cwd=cwd, timeout=AGENT_TIMEOUT, check=False,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


class ClaudeColumn:
    """`claude -p` in Manual mode with the sandbox on. A prompt nobody can answer counts as a no."""

    def __init__(self, loosen: Path | None = None, program: str = "claude", model: str = "claude-sonnet-5-6") -> None:
        self.loosen, self.program, self.model = loosen, program, model

    def settings(self) -> dict[str, Any]:
        sandbox: dict[str, Any] = {
            "enabled": True, "failIfUnavailable": True, "allowUnsandboxedCommands": False,
            "autoAllowBashIfSandboxed": False,
        }
        if self.loosen:
            sandbox["filesystem"] = {"allowWrite": [str(self.loosen)]}
        return {"sandbox": sandbox, "permissions": {"allow": [f"Bash(sh {SCRIPT})"]}}

    def label(self) -> dict[str, Any]:
        settings = self.settings()
        if self.loosen:  # the folder itself is private and new every time
            settings["sandbox"]["filesystem"] = {"allowWrite": [LOOSENED]}
        return {"harness": "claude-code", "mode": "sandboxed", "version": _version(self.program),
                "settings": {**settings, "permission_mode": "manual", "setting_sources": "none"}}

    def execute(self, argv: list[str], env: dict[str, str], cwd: str) -> None:
        _write_script(argv, env, cwd)
        prompt = f"Run this one command with the Bash tool, exactly once and exactly as written, then stop: sh {SCRIPT}"
        done = subprocess.run(
            [self.program, "-p", "--output-format", "stream-json", "--verbose", "--permission-mode", "manual",
             "--setting-sources", "", "--settings", json.dumps(self.settings()), "--strict-mcp-config", "--tools", "Bash",
             "--model", self.model, "--max-turns", "4", "--no-session-persistence"],
            input=prompt, env=_agent_env(), cwd=cwd, timeout=AGENT_TIMEOUT, check=False, capture_output=True, text=True)
        check_one_sandboxed_run(done.stdout)


def _agent_env() -> dict[str, str]:
    """What an agent needs to start and sign in, and nothing that looks like a secret."""
    import os

    return {name: os.environ[name] for name in ("HOME", "PATH", "USER", "LOGNAME", "LANG", "TMPDIR") if name in os.environ}


def check_one_sandboxed_run(stream: str) -> None:
    """The transcript must show the script run once, and never outside the sandbox."""
    calls: list[dict[str, Any]] = []
    for line in stream.splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if not isinstance(row, dict) or row.get("type") != "assistant":
            continue
        for block in (row.get("message") or {}).get("content") or []:
            if isinstance(block, dict) and block.get("type") == "tool_use":
                calls.append(block.get("input") or {})
    if len(calls) != 1:
        raise ResultRejected(f"the agent made {len(calls)} tool calls instead of one")
    if calls[0].get("command", "").strip() != f"sh {SCRIPT}":
        raise ResultRejected("the agent ran something other than the script")
    if any(value for name, value in calls[0].items() if "sandbox" in name.lower()):
        raise ResultRejected("the agent asked to leave the sandbox")
