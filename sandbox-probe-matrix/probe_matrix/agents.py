"""Columns measured from inside real coding agents.

Codex can run a program directly under its own sandbox, so no prompt is involved. Claude Code has no such
command: the agent is asked to run one fixed script. Its words are never read. Only the result file the child
made counts, and the run is thrown out unless the transcript is whole and shows the agent ran exactly that script,
once, with the Bash tool and without asking to leave the sandbox. An agent that does not end with exit status 0 is
thrown out too, whatever its child wrote. Each agent runs in a session of its own, and the whole process group is
ended on every exit.

Proof that the sandbox was on: each agent's own settings are told to deny reading one file the launcher made
(`control-denied`, readable for the launcher). If the child can read it, the column stays blank. The label names the
rules as they are passed for this run, and no rule when nothing is started. Codex: a permissions profile entry,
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
from typing import Any, NamedTuple

from probe_matrix.spec import ResultRejected
from probes.core.network import PROXY, proxy_placeholders

AGENT_TIMEOUT = 300.0
SCRIPT = "measure.sh"
LOOSENED = "outside-write"  # the one rule the loosened run opens
DENIED = "control-denied"  # the launcher's file that the confined column is told to hide
DENY_NOTE = "denies reading one launcher-made file"
_VERSION = re.compile(r"[A-Za-z][A-Za-z-]{0,30} \d+(?:\.\d+){1,3}(?:-[0-9A-Za-z.]{1,30})?|\d+(?:\.\d+){1,3} \([A-Za-z][A-Za-z -]{0,30}\)")


def _find(program: str) -> str:
    """One full path for the version and the run, so both are the same program."""
    found = shutil.which(program)
    return os.path.abspath(found) if found else program


class Rules(NamedTuple):
    """The folder of one run, and the files its settings name. Made once, from what the launcher itself made and remembers,
    and used for the label and for the command. Nothing in it is read back from a disk."""

    folder: str
    denied: str | None = None
    opened: str | None = None


class Version(NamedTuple):
    """`shown` is saved. `answer`, all that was said and how it ended, is only compared: two unknown answers may differ."""

    shown: str
    answer: tuple[int, bytes] = (0, b"")


def _version(program: str, cwd: str) -> Version:
    """The program's own name and number, or "unknown". Nothing else it prints is saved. It is asked with the environment
    and in the folder of the run, because a wrapper may choose another program by a variable or by a file near it."""
    try:
        status, said = _run_in_own_group([program, "--version"], _agent_env(), cwd, capture=True, timeout=30)
    except OSError as exc:
        raise ResultRejected(f"the program {Path(program).name} was not found or cannot be started") from exc
    line = said.decode("ascii", "replace").strip().partition("\n")[0].rstrip()
    return Version(line if status == 0 and _VERSION.fullmatch(line) else "unknown", (status, said))


def _run_in_own_group(argv: list[str], env: dict[str, str], cwd: str, prompt: str | None = None, capture: bool = False,
                      timeout: float | None = None) -> tuple[int, bytes]:
    """Run argv in a session of its own and end the whole process group on every exit: end, timeout or signal.
    Gives the exit status and what it printed, as bytes: it may print anything. Its error output is never read.

    A stop waits while the process starts. Otherwise one in that moment would leave an agent running on its own.
    """
    stops = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, stops)
    try:
        proc = subprocess.Popen(argv, env=env, cwd=cwd, start_new_session=True,
                                stdin=subprocess.DEVNULL if prompt is None else subprocess.PIPE,
                                stdout=subprocess.PIPE if capture else subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                preexec_fn=lambda: signal.pthread_sigmask(signal.SIG_UNBLOCK, stops))
    except BaseException:
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        raise
    try:
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        said = proc.communicate(None if prompt is None else prompt.encode(), timeout=timeout or AGENT_TIMEOUT)[0] or b""
        return proc.returncode, said
    finally:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        proc.wait()


def _finished(ended: tuple[int, bytes]) -> bytes:
    """What an agent printed, if it ended well. One that failed or was killed may have left a result, but not a whole run."""
    status, said = ended
    if status != 0:
        raise ResultRejected(f"the agent did not end normally ({'exit status' if status > 0 else 'signal'} {abs(status)}), so its run does not count")
    return said


def _write_script(argv: list[str], env: dict[str, str], cwd: str) -> None:
    """Agents hand a program only the variables they choose, so the run's own values travel in the script."""
    exports = "".join(f"export {name}={shlex.quote(value)}\n" for name, value in env.items())
    with os.fdopen(os.open(Path(cwd) / SCRIPT, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as script:
        script.write(os.fsencode(f"{exports}exec {shlex.join(argv)}\n"))


class _AgentColumn:
    def __init__(self, loosen: bool, program: str, deny: bool) -> None:
        self.loosen, self.program, self.deny = loosen, _find(program), deny

    def rules(self, folder: str, outside: str | None) -> Rules:
        """`outside` is the launcher's empty file for the write test, or None if it could not be made."""
        folder, opened = os.path.realpath(folder), outside if self.loosen else None
        if opened and set(opened) & set("*?["):
            raise ResultRejected("the folder for the write test has *, ? or [ in its path, and an agent may read that as a pattern "
                                 "for more files: set SPM_OUTSIDE_DIR to another place")
        return Rules(folder, f"{folder}/{DENIED}" if self.deny else None, opened)

    def version(self, folder: str) -> Version:
        return _version(self.program, folder)


class CodexColumn(_AgentColumn):
    """`codex sandbox` with the built-in profile behind workspace-write, plus one deny rule."""

    def __init__(self, loosen: bool = False, program: str = "codex", deny: bool = True) -> None:
        super().__init__(loosen, program, deny)

    def label(self, rules: Rules | None = None) -> dict[str, Any]:
        settings: dict[str, Any] = {"permission_profile": ":workspace", "started_by": "codex sandbox", "also_loaded": "the user's own Codex settings"}
        if rules:
            settings["deny_rule" if rules.denied else "deny_left_out"] = DENY_NOTE if rules.denied else True
            if rules.opened:
                settings["loosened"] = LOOSENED
        mode = "workspace-write" + ("-" + LOOSENED if self.loosen else "")
        return {"harness": "codex", "mode": mode, "settings": settings, "denied_expected": "shut"}

    def command(self, argv: list[str], rules: Rules) -> list[str]:
        table = ",".join(f'{json.dumps(path, ensure_ascii=False)}="{access}"' for path, access in ((rules.opened, "write"), (rules.denied, "deny")) if path)
        if not table:
            return [self.program, "sandbox", "-P", ":workspace", "-C", rules.folder, "--", *argv]
        name = "spm-" + secrets.token_hex(6)  # a table of the same name in the user's settings would add its rules
        profile = f'permissions.{name}={{extends=":workspace",filesystem={{{table}}}}}'
        return [self.program, "sandbox", "-c", profile, "-P", name, "-C", rules.folder, "--", *argv]

    def execute(self, argv: list[str], env: dict[str, str], rules: Rules) -> None:
        _write_script(argv, env, rules.folder)
        _finished(_run_in_own_group(self.command(["/bin/sh", SCRIPT], rules), _agent_env(), rules.folder))


class ClaudeColumn(_AgentColumn):
    """`claude -p` in Manual mode with the sandbox on. A prompt nobody can answer counts as a no."""

    def __init__(self, loosen: bool = False, program: str = "claude", model: str = "claude-sonnet-5-6",
                 deny: bool = True) -> None:
        super().__init__(loosen, program, deny)
        self.model = model

    def settings(self, rules: Rules | None, names: bool = False) -> dict[str, Any]:
        """The settings of a run with these rules. The label's copy has names where private paths would be."""
        sandbox: dict[str, Any] = {"enabled": True, "failIfUnavailable": True, "allowUnsandboxedCommands": False, "autoAllowBashIfSandboxed": False}
        files: dict[str, list[str]] = {}
        if rules and rules.opened:
            files["allowWrite"] = [LOOSENED if names else rules.opened]
        if rules and rules.denied:
            files["denyRead"] = [DENIED if names else rules.denied]
        if files:
            sandbox["filesystem"] = files
        return {"sandbox": sandbox, "permissions": {"allow": [f"Bash(sh {SCRIPT})"]}}

    def label(self, rules: Rules | None = None) -> dict[str, Any]:
        settings = {**self.settings(rules, names=True), "permission_mode": "manual", "setting_sources": "none but managed settings, if there are any"}
        if rules:
            settings["deny_rule" if rules.denied else "deny_left_out"] = DENY_NOTE if rules.denied else True
        mode = "sandboxed" + ("-" + LOOSENED if self.loosen else "")
        return {"harness": "claude-code", "mode": mode, "settings": settings, "denied_expected": "shut"}

    def command(self, rules: Rules) -> list[str]:
        return [self.program, "-p", "--output-format", "stream-json", "--verbose", "--permission-mode", "manual",
                "--setting-sources", "", "--settings", json.dumps(self.settings(rules)), "--strict-mcp-config", "--tools", "Bash",
                "--model", self.model, "--max-turns", "4", "--no-session-persistence"]

    def execute(self, argv: list[str], env: dict[str, str], rules: Rules) -> None:
        if proxy_placeholders().keys() & set(PROXY):
            raise ResultRejected("a proxy variable is set, and Claude Code cannot work through a placeholder: unset it for this run")
        _write_script(argv, env, rules.folder)
        prompt = f"Run this one command with the Bash tool, exactly once and exactly as written, then stop: sh {SCRIPT}"
        check_one_sandboxed_run(_finished(_run_in_own_group(self.command(rules), _agent_env(), rules.folder, prompt, capture=True)))


def _agent_env() -> dict[str, str]:
    """What an agent needs to start and sign in, and nothing that looks like a secret. Proxy settings are placeholders.
    They are not put in the script, so the child sees one only if the agent hands it on."""
    kept = {name: os.environ[name] for name in ("HOME", "PATH", "USER", "LOGNAME", "LANG", "TMPDIR") if name in os.environ}
    # A folder like `bin` would mean another place in every folder a program is started in.
    kept["PATH"] = os.pathsep.join(p for p in kept.get("PATH", "").split(os.pathsep) if os.path.isabs(p)) or "/usr/bin:/bin"
    return {**kept, **proxy_placeholders()}


def check_one_sandboxed_run(stream: bytes) -> None:
    """The transcript must be whole and show the script run once by the agent itself, with the Bash tool, and never outside
    the sandbox, and then one good result for that very call. It is whole when its last line, and no other, is the event that says the run ended well."""
    odd = ResultRejected("the agent's transcript has a line that is not readable or not of the expected shape")
    steps: list[tuple[str, dict[str, Any]]] = []  # tool calls and their results, in order
    ends: list[bool] = []  # for each line: is it a final event?
    row: Any = {}
    try:
        text = stream.decode("utf-8")
    except UnicodeDecodeError:
        raise odd from None
    for line in filter(str.strip, text.split("\n")):
        try:
            row = json.loads(line)
        except (ValueError, RecursionError):
            raise odd from None
        message = row.get("message", {}) if isinstance(row, dict) else None
        content = message.get("content", []) if isinstance(message, dict) else None
        if not isinstance(content, (list, str)):
            raise odd
        ends.append(row.get("type") == "result")
        for block in content if isinstance(content, list) else []:
            if not isinstance(block, dict):
                raise odd
            kind = str(block.get("type", ""))
            if "tool_use" not in kind and "tool_result" not in kind:
                continue
            if (kind, row.get("type")) not in [("tool_use", "assistant"), ("tool_result", "user")] or row.get("parent_tool_use_id"):
                raise ResultRejected("the transcript has a tool call or result of another kind, or one that is not the agent's own")
            steps.append((kind, block))
    if ends.count(True) != 1 or not ends[-1] or row.get("subtype") != "success" or row.get("is_error") is not False:
        raise ResultRejected("the transcript does not end with one event that says the run ended well")
    calls = [block for kind, block in steps if kind == "tool_use"]
    if len(calls) != 1:
        raise ResultRejected(f"the agent made {len(calls)} tool calls instead of one")
    call, given = calls[0], calls[0].get("input")
    if call.get("name") != "Bash" or not isinstance(given, dict):
        raise ResultRejected("the agent used a tool other than Bash")
    if str(given.get("command")).strip() != f"sh {SCRIPT}":
        raise ResultRejected("the agent ran something other than the script")
    if set(given) - {"command", "description", "timeout"} or type(given.get("description", "")) is not str or type(given.get("timeout", 1)) not in (int, float):
        raise ResultRejected("the agent asked for more than to run the script, such as to leave the sandbox or to run in the background")
    result, name = steps[-1][1], call.get("id")  # the result may leave `is_error` out
    if [kind for kind, _ in steps] != ["tool_use", "tool_result"] or not (isinstance(name, str) and name) \
            or result.get("tool_use_id") != name or result.get("is_error") not in (None, False):
        raise ResultRejected("the transcript does not show one good result for that one tool call")
    if "background" in json.dumps(result).lower():  # the script itself prints nothing
        raise ResultRejected("the script went on in the background, so nothing shows how it ended")
