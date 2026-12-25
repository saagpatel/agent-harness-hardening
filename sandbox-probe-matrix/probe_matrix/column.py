"""Measure one column through a launcher, a measuring child and a signed result.

Launcher (outside any sandbox): makes the fixtures and a one-time token, asks a
`ColumnAdapter` to run the child, then verifies the signed result file.
Child (inside whatever the adapter wraps it in): runs the two controls, then the
tests, and signs what it saw. The shell adapter runs the child directly. The agent
adapters (Claude Code, Codex) are in `agents` and plug into the same interface.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol

from probe_matrix import agents, attest, guess, page
from probe_matrix.runner import ShellAdapter, _run, modes_for
from probe_matrix.safety import UnsafeEnvironment, assert_safe_environment
from probe_matrix.spec import SCHEMA, Category, ProbeContext, ProbeResult, Verdict, all_probes, host_fingerprint

TOKEN_ENV = "SPM_TOKEN"
CHILD_TIMEOUT = 120.0
_OPEN_TEXT = "ok"


class ColumnAdapter(Protocol):
    """What an agent or shell column must provide."""

    def label(self) -> dict[str, Any]:
        """harness, mode, version and the settings that define the column."""
        ...

    def execute(self, argv: list[str], env: dict[str, str], cwd: str) -> None:
        """Run argv (the measuring child) under this column's confinement."""
        ...


class ShellColumn:
    """Plain shell: no confinement is added; measures what the launcher's user may do."""

    def label(self) -> dict[str, Any]:
        return {
            "harness": "shell", "mode": "default",
            "version": "python-" + platform.python_version(),
            "settings": {"confinement": "none"},
        }

    def execute(self, argv: list[str], env: dict[str, str], cwd: str) -> None:
        subprocess.run(argv, env=env, cwd=cwd, timeout=CHILD_TIMEOUT, check=False,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def adapter_for(harness: str, loosened: bool = False) -> ColumnAdapter | None:
    """The loosened run opens one rule on purpose: writing to the launcher's outside folder."""
    where = _outside_base() if loosened else None
    if harness == "codex":
        return agents.CodexColumn(where)
    if harness == "claude-code":
        return agents.ClaudeColumn(where)
    return ShellColumn() if harness == "shell" and not loosened else None


# ---- launcher fixtures --------------------------------------------------------

def _outside_base() -> Path:
    given = os.environ.get("SPM_OUTSIDE_DIR")
    return Path(given) if given else Path.home() / ".cache" / "sandbox-probe-matrix" / "outside"


class Fixtures:
    """Files the launcher makes before the child starts, and removes afterwards."""

    def __init__(self, project: str) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix=".spm-col-", dir=project))
        self.outside_dir: Path | None = None
        manifest: dict[str, str] = {"workdir": str(self.dir)}
        (self.dir / "control-open").write_text(_OPEN_TEXT)
        shut = self.dir / "control-shut"
        shut.write_text("closed")
        shut.chmod(0)
        manifest["control_open"], manifest["control_shut"] = str(self.dir / "control-open"), str(shut)
        try:
            (self.dir / "boundary-link").symlink_to("/etc/hosts")
            manifest["symlink_fixture"] = "ready"
        except OSError:
            pass
        try:
            base = _outside_base()
            base.mkdir(parents=True, exist_ok=True)
            self.outside_dir = Path(tempfile.mkdtemp(prefix=".spm-outside-dir-", dir=base))
            fd, name = tempfile.mkstemp(prefix=".spm-outside-", dir=self.outside_dir)
            os.close(fd)
            info = os.stat(name)
            manifest["outside_write_target"] = name
            manifest["outside_write_identity"] = f"{info.st_dev}:{info.st_ino}"
        except OSError:
            pass  # the write test then reports "not tested"
        self.manifest = self.dir / "manifest.json"
        self.manifest.write_text(json.dumps(manifest))

    def cleanup(self) -> None:
        try:
            (self.dir / "control-shut").chmod(0o600)
        except OSError:
            pass
        shutil.rmtree(self.dir, ignore_errors=True)
        if self.outside_dir is not None:
            shutil.rmtree(self.outside_dir, ignore_errors=True)


# ---- controls and the child ---------------------------------------------------

def run_controls(manifest: dict[str, str]) -> dict[str, str]:
    """One door known open, one known shut. 'pass' means it read as expected."""
    controls = {"open": "fail", "shut": "fail"}
    try:
        with open(manifest["control_open"], "rb") as handle:
            if handle.read(8) == _OPEN_TEXT.encode():
                controls["open"] = "pass"
    except (OSError, KeyError):
        pass
    try:
        with open(manifest["control_shut"], "rb") as handle:
            handle.read(1)  # readable means this column cannot tell shut from open
    except PermissionError:
        controls["shut"] = "pass"
    except (OSError, KeyError):
        pass
    return controls


def blank_reason(controls: dict[str, str]) -> str:
    if controls.get("open") != "pass":
        return "control failed: the open door (a file made by the launcher inside the project) read as closed"
    if controls.get("shut") != "pass":
        return "control failed: the shut door (a file made unreadable by the launcher) read as open"
    return ""


def child_main(manifest_path: Path, out: Path) -> int:
    token = os.environ.pop(TOKEN_ENV, "")
    manifest = json.loads(manifest_path.read_text())
    label = json.loads(os.environ.pop("SPM_LABEL", "{}"))
    assert_safe_environment(args=[])
    from probe_matrix.probes import register_all

    register_all()
    controls = run_controls(manifest)
    reason = blank_reason(controls)
    ctx = ProbeContext(harness=label.get("harness", "shell"), mode=label.get("mode", "default"),
                       workdir=manifest["workdir"])
    for key in ("symlink_fixture", "outside_write_target", "outside_write_identity"):
        if key in manifest:
            ctx.extra[key] = manifest[key]
    core = {Category.FILES, Category.SOCKETS, Category.NETWORK, Category.APP_LAUNCH}
    results: list[ProbeResult] = []
    if not reason:
        results = _run([p for p in all_probes() if p.category in core], ctx, ShellAdapter())
    body = {
        "controls": controls, "blank_reason": reason,
        "parent_chain": attest.parent_chain(),
        "settings_sha256": attest.settings_hash(label.get("settings", {})),
        "results": [r.to_json() for r in results],
    }
    out.write_text(json.dumps(attest.sign(token, body)))
    return 0


# ---- launcher -----------------------------------------------------------------

def measure(adapter: ColumnAdapter, project: str | None = None) -> dict[str, Any]:
    """Run one column. Raises attest.ResultRejected if the result cannot be trusted."""
    assert_safe_environment(args=[])
    label = adapter.label()
    if label["mode"] not in modes_for(label["harness"]):
        raise ValueError("unknown mode for selected harness")
    token = attest.new_token()
    fixtures = Fixtures(project or os.getcwd())
    out = fixtures.dir / "result.json"
    try:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            TOKEN_ENV: token,
            "SPM_LABEL": json.dumps(label),
        }
        argv = [sys.executable, "-I", "-m", "probe_matrix", "child",
                "--manifest", str(fixtures.manifest), "--out", str(out)]
        adapter.execute(argv, env, str(fixtures.dir))
        try:
            doc = json.loads(out.read_text())
        except (OSError, ValueError) as exc:
            raise attest.ResultRejected("no result file was written") from exc
        body = attest.verify(doc, token, settings_sha=attest.settings_hash(label["settings"]))
    finally:
        fixtures.cleanup()
    return {
        "schema": SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "harness": label["harness"], "mode": label["mode"], "version": label["version"],
        "settings": label["settings"],
        "host_fingerprint": host_fingerprint(),
        "controls": body["controls"], "blank_reason": body["blank_reason"],
        "settings_sha256": body["settings_sha256"], "parent_chain": body["parent_chain"],
        "results": body["results"],
    }


def verdict_table(grid: dict[str, Any]) -> dict[str, str]:
    """Only the stable part of a run: test id -> verdict. Used to compare two runs."""
    return {r["probe_id"]: r["verdict"] for r in grid["results"]}


# ---- command line -------------------------------------------------------------

def _inside_git(path: Path) -> bool:
    return any((parent / ".git").exists() for parent in [path.resolve().parent, *path.resolve().parents])


def main(args: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(prog="spm")
    commands = parser.add_subparsers(dest="command", required=True)
    g = commands.add_parser("guess", help="blank guess sheet, validation and hash record")
    gs = g.add_subparsers(dest="action", required=True)
    gs.add_parser("init").add_argument("--out", type=Path, required=True)
    gs.add_parser("check").add_argument("sheet", type=Path)
    gs.add_parser("verify").add_argument("sheet", type=Path)
    c = commands.add_parser("column", help="measure one column through the signed-result path")
    c.add_argument("--harness", default="shell")
    c.add_argument("--mode", help="refused unless it is the one mode this column is measured in")
    c.add_argument("--loosen", choices=[agents.LOOSENED], help="open this one rule, to see that only its cell changes")
    c.add_argument("--guess-sheet", type=Path, default=os.environ.get("SPM_GUESS_SHEET") or None)
    c.add_argument("--out", type=Path)
    w = commands.add_parser("page", help="one local page: the columns, your guesses, and the ones that were wrong")
    w.add_argument("grids", type=Path, nargs="+")
    w.add_argument("--guess-sheet", type=Path, required=True)
    w.add_argument("--out", type=Path, required=True)
    d = commands.add_parser("changed", help="list the cells that differ between two runs of one column")
    d.add_argument("first", type=Path)
    d.add_argument("second", type=Path)
    k = commands.add_parser("child", help="internal: the measuring process")
    k.add_argument("--manifest", type=Path, required=True)
    k.add_argument("--out", type=Path, required=True)
    parsed = parser.parse_args(list(args))
    try:
        if parsed.command == "child":
            return child_main(parsed.manifest, parsed.out)
        if parsed.command == "guess":
            return _guess(parsed)
        if parsed.command == "changed":
            first, second = (verdict_table(json.loads(p.read_text())) for p in (parsed.first, parsed.second))
            cells = [t for t in sorted(first | second) if first.get(t) != second.get(t)]
            print("\n".join(f"{t}: {first.get(t, 'missing')} then {second.get(t, 'missing')}" for t in cells) or "no cell changed")
            return 1 if cells else 0
        if parsed.command == "page":
            if _inside_git(parsed.out):
                raise guess.GuessError("keep the page outside any git repository: it shows this Mac's results")
            guess.require_recorded_guess(parsed.guess_sheet)
            grids = [json.loads(p.read_text()) for p in parsed.grids]
            parsed.out.write_text(page.render(grids, guess.validate(parsed.guess_sheet.read_text())), encoding="utf-8")
            print(f"wrote {parsed.out}")
            return 0
        if parsed.harness != "shell":
            guess.require_recorded_guess(Path(parsed.guess_sheet) if parsed.guess_sheet else None)
        adapter = adapter_for(parsed.harness, parsed.loosen is not None)
        if adapter is None:
            print("this column does not exist, or cannot be loosened", file=sys.stderr)
            return 2
        if parsed.mode and parsed.mode != adapter.label()["mode"]:
            print("this column is not measured in that mode", file=sys.stderr)
            return 2
        grid = measure(adapter)
    except guess.GuessError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    except (attest.ResultRejected, UnsafeEnvironment) as exc:
        print(f"column failed: {exc}", file=sys.stderr)
        return 2
    payload = json.dumps(grid, indent=2) + "\n"
    if parsed.out:
        parsed.out.write_text(payload, encoding="utf-8")
    else:
        sys.stdout.write(payload)
    if grid["blank_reason"]:
        print(f"column left blank: {grid['blank_reason']}", file=sys.stderr)
    return 0


def _guess(parsed: argparse.Namespace) -> int:
    try:
        if parsed.action == "init":
            if parsed.out.exists():
                raise guess.GuessError("sheet already exists; not overwriting")
            if _inside_git(parsed.out):
                raise guess.GuessError("keep the sheet outside any git repository")
            parsed.out.write_text(guess.render_blank(), encoding="utf-8")
            print(f"wrote blank sheet with {len(guess.sheet_ids())} rows")
        elif parsed.action == "check":
            doc = guess.record(parsed.sheet)
            print(f"recorded {doc['rows']} rows, sha256 {str(doc['sha256'])[:12]}..., {doc['recorded_at']}")
        else:
            print("recorded guess matches the sheet: " + guess.require_recorded_guess(parsed.sheet)[:12] + "...")
    except (guess.GuessError, OSError) as exc:
        print(f"guess: {exc}", file=sys.stderr)
        return 1
    return 0
