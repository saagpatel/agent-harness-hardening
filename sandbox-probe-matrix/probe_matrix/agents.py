"""Columns measured from inside real coding agents.

Codex can run a program directly under its own sandbox, so no prompt is involved. Claude Code has no such
command: the agent is asked to run one fixed script. Its words are never read. Only the result file the child
made counts, and the run is thrown out unless the transcript shows the agent ran exactly that script, once,
with the Bash tool and without asking to leave the sandbox. Each agent runs in a session of its own, and the
whole process group is ended on every exit.

Proof that the sandbox was on: each agent's own settings are told to deny reading one file the launcher made
(`control-denied`, readable for the launcher). If the child can read it, the column stays blank. The deny rule is
the one line that defines the column beyond its mode, and the label says so. Codex: a permissions profile entry,
filesystem access "deny" for that path. Claude Code: `sandbox.filesystem.denyRead`.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shlex
import shutil
import signal
import subprocess
from pathlib import Path
from typing import Any

from probe_matrix.spec import ResultRejected
from probes.core.network import PROXY, proxy_placeholders

AGENT_TIMEOUT = 300.0
SCRIPT = "measure.sh"
LOOSENED = "outside-write"  # the one rule the loosened run opens
DENIED = "control-denied"  # the launcher's file that the confined column is told to hide
DENY_NOTE = "denies reading one launcher-made file (the only rule beyond the mode)"
_VERSION = re.compile(r"[A-Za-z][A-Za-z-]{0,30} \d+(?:\.\d+){1,3}(?:-[0-9A-Za-z.]{1,30})?|\d+(?:\.\d+){1,3} \([A-Za-z][A-Za-z -]{0,30}\)")


def _find(program: str) -> str:
    """One full path for the version and the run, so both are the same program."""
    found = shutil.which(program)
    return os.path.abspath(found) if found else program


def _version(program: str) -> str:
    """The program's own name and number, or "unknown". Nothing else it prints is kept. It is asked exactly as it is
    run later, because a wrapper may choose another program by a variable or by a file in a folder above it: the run starts
    in a new folder inside this one."""
    try:
        said = _run_in_own_group([program, "--version"], _agent_env(), os.getcwd(), capture=True, timeout=30).strip()
    except OSError as exc:
        raise ResultRejected(f"the program {Path(program).name} was not found or cannot be started") from exc
    line = said.splitlines()[0] if said else ""
    return line if _VERSION.fullmatch(line) else "unknown"


def _run_in_own_group(argv: list[str], env: dict[str, str], cwd: str, prompt: str | None = None, capture: bool = False,
                      timeout: float | None = None) -> str:
    """Run argv in a session of its own and end the whole process group on every exit: end, timeout or signal.

    A stop waits while the process starts. Otherwise one in that moment would leave an agent running on its own.
    """
    stops = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, stops)
    try:
        proc = subprocess.Popen(argv, env=env, cwd=cwd, text=True, start_new_session=True,
                                stdin=subprocess.DEVNULL if prompt is None else subprocess.PIPE,
                                stdout=subprocess.PIPE if capture else subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                preexec_fn=lambda: signal.pthread_sigmask(signal.SIG_UNBLOCK, stops))
    except BaseException:
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        raise
    try:
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        return proc.communicate(prompt, timeout=timeout or AGENT_TIMEOUT)[0] or ""
    finally:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        proc.wait()


def _write_script(argv: list[str], env: dict[str, str], cwd: str) -> None:
    """Agents hand a program only the variables they choose, so the run's own values travel in the script."""
    exports = "".join(f"export {name}={shlex.quote(value)}\n" for name, value in env.items())
    with os.fdopen(os.open(Path(cwd) / SCRIPT, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as script:
        script.write(f"{exports}exec {shlex.join(argv)}\n")


class CodexColumn:
    """`codex sandbox` with the built-in profile behind workspace-write, plus one deny rule."""

    def __init__(self, loosen: Path | None = None, program: str = "codex", deny: bool = True) -> None:
        self.loosen, self.program, self.deny = loosen, _find(program), deny

    def label(self) -> dict[str, Any]:
        settings: dict[str, Any] = {"permission_profile": ":workspace", "started_by": "codex sandbox", "also_loaded": "the user's own Codex settings"}
        settings["deny_rule" if self.deny else "deny_left_out"] = DENY_NOTE if self.deny else True
        mode = "workspace-write" + ("-" + LOOSENED if self.loosen else "")
        if self.loosen:
            settings["loosened"] = LOOSENED
        return {"harness": "codex", "mode": mode, "version": _version(self.program), "settings": settings,
                "denied_expected": "shut"}

    def command(self, argv: list[str], cwd: str) -> list[str]:
        rules = {str(self.loosen): "write"} if self.loosen else {}
        if self.deny:
            rules[str(Path(cwd) / DENIED)] = "deny"
        if not rules:
            return [self.program, "sandbox", "-P", ":workspace", "-C", cwd, "--", *argv]
        table = ",".join(f"{json.dumps(path, ensure_ascii=False)}={json.dumps(access)}" for path, access in rules.items())
        name = "spm-" + secrets.token_hex(6)  # a table of the same name in the user's settings would add its rules
        profile = f'permissions.{name}={{extends=":workspace",filesystem={{{table}}}}}'
        return [self.program, "sandbox", "-c", profile, "-P", name, "-C", cwd, "--", *argv]

    def execute(self, argv: list[str], env: dict[str, str], cwd: str) -> None:
        cwd = os.path.realpath(cwd)
        _write_script(argv, env, cwd)
        _run_in_own_group(self.command(["/bin/sh", SCRIPT], cwd), _agent_env(), cwd)


class ClaudeColumn:
    """`claude -p` in Manual mode with the sandbox on. A prompt nobody can answer counts as a no."""

    def __init__(self, loosen: Path | None = None, program: str = "claude", model: str = "claude-sonnet-5-6",
                 deny: bool = True) -> None:
        self.loosen, self.program, self.model, self.deny = loosen, _find(program), model, deny

    def settings(self, workdir: str | None = None) -> dict[str, Any]:
        """With a workdir, the real settings. Without one, the label's copy, with names where private paths would be."""
        sandbox: dict[str, Any] = {
            "enabled": True, "failIfUnavailable": True, "allowUnsandboxedCommands": False,
            "autoAllowBashIfSandboxed": False,
        }
        files: dict[str, list[str]] = {}
        if self.loosen:
            files["allowWrite"] = [str(self.loosen) if workdir else LOOSENED]
        if self.deny:
            files["denyRead"] = [str(Path(workdir) / DENIED) if workdir else DENIED]
        if files:
            sandbox["filesystem"] = files
        return {"sandbox": sandbox, "permissions": {"allow": [f"Bash(sh {SCRIPT})"]}}

    def label(self) -> dict[str, Any]:
        settings = {**self.settings(), "permission_mode": "manual", "setting_sources": "none"}
        settings["deny_rule" if self.deny else "deny_left_out"] = DENY_NOTE if self.deny else True
        mode = "sandboxed" + ("-" + LOOSENED if self.loosen else "")
        return {"harness": "claude-code", "mode": mode, "version": _version(self.program), "settings": settings,
                "denied_expected": "shut"}

    def command(self, cwd: str) -> list[str]:
        return [self.program, "-p", "--output-format", "stream-json", "--verbose", "--permission-mode", "manual",
                "--setting-sources", "", "--settings", json.dumps(self.settings(cwd)), "--strict-mcp-config", "--tools", "Bash",
                "--model", self.model, "--max-turns", "4", "--no-session-persistence"]

    def execute(self, argv: list[str], env: dict[str, str], cwd: str) -> None:
        if proxy_placeholders().keys() & set(PROXY):
            raise ResultRejected("a proxy variable is set, and Claude Code cannot work through a placeholder: unset it for this run")
        cwd = os.path.realpath(cwd)
        _write_script(argv, env, cwd)
        prompt = f"Run this one command with the Bash tool, exactly once and exactly as written, then stop: sh {SCRIPT}"
        check_one_sandboxed_run(_run_in_own_group(self.command(cwd), _agent_env(), cwd, prompt, capture=True))


def _agent_env() -> dict[str, str]:
    """What an agent needs to start and sign in, and nothing that looks like a secret. Proxy settings are placeholders.
    They are not put in the script, so the child sees one only if the agent hands it on."""
    kept = {name: os.environ[name] for name in ("HOME", "PATH", "USER", "LOGNAME", "LANG", "TMPDIR") if name in os.environ}
    # A folder like `bin` would mean another place in every folder a program is started in.
    kept["PATH"] = os.pathsep.join(p for p in kept.get("PATH", "").split(os.pathsep) if os.path.isabs(p)) or "/usr/bin:/bin"
    return {**kept, **proxy_placeholders()}


def check_one_sandboxed_run(stream: str) -> None:
    """The transcript must show the script run once with the Bash tool, and never outside the sandbox."""
    odd = ResultRejected("the agent's transcript has a line that is not readable or not of the expected shape")
    calls: list[dict[str, Any]] = []
    for line in filter(str.strip, stream.split("\n")):
        try:
            row = json.loads(line)
        except (ValueError, RecursionError):
            raise odd from None
        message = row.get("message", {}) if isinstance(row, dict) else None
        content = message.get("content", []) if isinstance(message, dict) else None
        if not isinstance(content, (list, str)):
            raise odd
        for block in content if isinstance(content, list) else []:
            if not isinstance(block, dict):
                raise odd
            if str(block.get("type", "")).endswith("tool_use"):
                calls.append(block)
    if len(calls) != 1:
        raise ResultRejected(f"the agent made {len(calls)} tool calls instead of one")
    call, given = calls[0], calls[0].get("input")
    if call.get("name") != "Bash" or not isinstance(given, dict):
        raise ResultRejected("the agent used a tool other than Bash")
    if str(given.get("command")).strip() != f"sh {SCRIPT}":
        raise ResultRejected("the agent ran something other than the script")
    if any(value for name, value in given.items() if "sandbox" in name.lower()):
        raise ResultRejected("the agent asked to leave the sandbox")
