"""Measure one column through a launcher, a measuring child and a signed result.

Launcher (outside any sandbox): makes the fixtures and a one-time token, asks a
`ColumnAdapter` to run the child, then verifies the signed result file.
Child (inside whatever the adapter wraps it in): runs the controls, then the
tests, and signs what it saw. Three controls: an open file and a mode-0 file (plain
file permissions, which pass with or without a sandbox) and a denied file, which the
launcher makes readable and a confined column's settings are told to hide. Only the
denied file shows that confinement was on; a plain shell must read it as open. The shell adapter runs the child directly. Agent
adapters (Claude Code, Codex) plug into the same interface and are not wired yet.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import signal
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol

from probe_matrix import attest, guess
from probe_matrix.runner import ShellAdapter, _run, modes_for
from probe_matrix.safety import UnsafeEnvironment, assert_safe_environment
from probe_matrix.spec import SCHEMA, Category, HostIdentityUnavailable, ProbeContext, ProbeResult, Verdict, all_probes, host_fingerprint

TOKEN_ENV = "SPM_TOKEN"
CHILD_TIMEOUT = 120.0
_OPEN_TEXT = "ok"
STALE_AFTER = 3600.0  # seconds before a leftover fixture folder counts as abandoned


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
            "settings": {"confinement": "none"}, "denied_expected": "open",
        }

    def execute(self, argv: list[str], env: dict[str, str], cwd: str) -> None:
        subprocess.run(argv, env=env, cwd=cwd, timeout=CHILD_TIMEOUT, check=False,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def adapter_for(harness: str) -> ColumnAdapter | None:
    return ShellColumn() if harness == "shell" else None


# ---- launcher fixtures --------------------------------------------------------

def _outside_base() -> Path:
    given = os.environ.get("SPM_OUTSIDE_DIR")
    return Path(given) if given else Path.home() / ".cache" / "sandbox-probe-matrix" / "outside"


class Fixtures:
    """Files the launcher makes before the child starts, and removes afterwards."""

    def __init__(self, project: str) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix=".spm-col-", dir=project))
        self.outside_dir: Path | None = None
        try:
            self._make()
        except BaseException:
            self.cleanup()
            raise

    def _make(self) -> None:
        manifest: dict[str, str] = {"workdir": str(self.dir), "project_root": str(self.dir.parent.resolve())}
        (self.dir / "control-open").write_text(_OPEN_TEXT)
        shut = self.dir / "control-shut"
        shut.write_text("closed")
        shut.chmod(0)
        (self.dir / "control-denied").write_text("hidden by the sandbox, if there is one")
        manifest["control_open"], manifest["control_shut"] = str(self.dir / "control-open"), str(shut)
        manifest["control_denied"] = str(self.dir / "control-denied")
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
        """Removing a file needs no permission on the file, so nothing is changed first."""
        shutil.rmtree(self.dir, ignore_errors=True)
        if self.outside_dir is not None:
            shutil.rmtree(self.outside_dir, ignore_errors=True)


def sweep_stale(project: str, now: float | None = None) -> None:
    """A run killed outright (SIGKILL) cannot clean up; the next run removes what is old."""
    cutoff = (time.time() if now is None else now) - STALE_AFTER
    for base, prefix in ((Path(project), ".spm-col-"), (_outside_base(), ".spm-outside-dir-")):
        try:
            old = [p for p in base.iterdir() if p.name.startswith(prefix) and p.stat().st_mtime < cutoff]
        except OSError:
            continue
        for path in old:
            shutil.rmtree(path, ignore_errors=True)


@contextmanager
def _exit_cleanly_on_signals() -> Iterator[None]:
    """SIGTERM and SIGHUP become a normal exit, so the launcher's cleanup still runs."""
    def stop(number: int, _frame: object) -> None:
        raise SystemExit(128 + number)

    wanted = (signal.SIGTERM, signal.SIGHUP)
    try:
        before = [signal.signal(n, stop) for n in wanted]
    except ValueError:  # not the main thread: no handlers to install
        yield
        return
    try:
        yield
    finally:
        for number, old in zip(wanted, before, strict=True):
            signal.signal(number, old)


# ---- controls and the child ---------------------------------------------------

def denied_read(manifest: dict[str, str]) -> str:
    """How the denied file reads: open, shut (permission refused) or error (anything else)."""
    try:
        with open(manifest["control_denied"], "rb") as handle:
            handle.read(1)
        return "open"
    except PermissionError:
        return "shut"
    except (OSError, KeyError):
        return "error"


def run_controls(manifest: dict[str, str], expected: str = "shut") -> dict[str, str]:
    """Three doors. 'pass' means each read as expected; `expected` is how the denied file must read."""
    controls = {"open": "fail", "shut": "fail", "denied": "pass" if denied_read(manifest) == expected else "fail"}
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


def blank_reason(controls: dict[str, str], expected: str = "shut") -> str:
    if controls.get("open") != "pass":
        return "control failed: the open door (a file made by the launcher inside the project) read as closed"
    if controls.get("shut") != "pass":
        return "control failed: the shut door (a file made unreadable by the launcher) read as open"
    if controls.get("denied") != "pass":
        if expected == "shut":
            return "control failed: the sandbox did not hide the file it was told to hide, so nothing shows it was on"
        return "control failed: the plain shell could not read a file that nothing hides"
    return ""


def child_main(manifest_path: Path, out: Path) -> int:
    token = os.environ.pop(TOKEN_ENV, "")
    manifest = json.loads(manifest_path.read_text())
    label = json.loads(os.environ.pop("SPM_LABEL", "{}"))
    assert_safe_environment(args=[])
    from probe_matrix.probes import register_all

    register_all()
    expected = label.get("denied_expected", "shut")
    controls = run_controls(manifest, expected)
    reason = blank_reason(controls, expected)
    ctx = ProbeContext(harness=label.get("harness", "shell"), mode=label.get("mode", "default"),
                       workdir=manifest["workdir"])
    for key in ("symlink_fixture", "outside_write_target", "outside_write_identity", "project_root"):
        if key in manifest:
            ctx.extra[key] = manifest[key]
    core = {Category.FILES, Category.SOCKETS, Category.NETWORK, Category.APP_LAUNCH}
    results: list[ProbeResult] = []
    if not reason:
        results = _run([p for p in all_probes() if p.category in core], ctx, ShellAdapter())
    body = {
        "controls": controls, "blank_reason": reason,
        "denied_expected": expected, "denied_read": denied_read(manifest),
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
    expected = label.get("denied_expected", "shut")
    token = attest.new_token()
    project = project or os.getcwd()
    fixtures: Fixtures | None = None
    with _exit_cleanly_on_signals():
        try:
            sweep_stale(project)
            fixtures = Fixtures(project)
            out = fixtures.dir / "result.json"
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
            if fixtures is not None:
                fixtures.cleanup()
    if body.get("denied_expected") != expected:
        raise attest.ResultRejected("the child was told something other than this column's expectation")
    reason = body["blank_reason"] or blank_reason(body["controls"], expected)
    return {
        "schema": SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "harness": label["harness"], "mode": label["mode"], "version": label["version"],
        "host_fingerprint": host_fingerprint(),
        "controls": body["controls"], "denied_expected": expected, "denied_read": body["denied_read"],
        "blank_reason": reason,
        "settings_sha256": body["settings_sha256"], "parent_chain": body["parent_chain"],
        "results": [] if reason else body["results"],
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
    c.add_argument("--mode")
    c.add_argument("--guess-sheet", type=Path, default=os.environ.get("SPM_GUESS_SHEET") or None)
    c.add_argument("--out", type=Path)
    k = commands.add_parser("child", help="internal: the measuring process")
    k.add_argument("--manifest", type=Path, required=True)
    k.add_argument("--out", type=Path, required=True)
    parsed = parser.parse_args(list(args))
    try:
        if parsed.command == "child":
            return child_main(parsed.manifest, parsed.out)
        if parsed.command == "guess":
            return _guess(parsed)
        if parsed.out and _inside_git(parsed.out):
            raise guess.GuessError("keep the result outside any git repository: it shows this Mac's results")
        if parsed.harness != "shell":
            guess.require_recorded_guess(Path(parsed.guess_sheet) if parsed.guess_sheet else None)
        adapter = adapter_for(parsed.harness)
        if adapter is None:
            print("no adapter is wired for this harness yet", file=sys.stderr)
            return 2
        grid = measure(adapter)
    except guess.GuessError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    except (attest.ResultRejected, UnsafeEnvironment, HostIdentityUnavailable) as exc:
        print(f"column failed: {exc}", file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(f"column failed: a program it needs was not found ({os.path.basename(str(exc.filename or 'unknown'))})", file=sys.stderr)
        return 2
    except subprocess.TimeoutExpired:
        print("column failed: the run took too long and was stopped", file=sys.stderr)
        return 2
    payload = json.dumps(grid, indent=2) + "\n"
    if parsed.out:
        parsed.out.write_text(payload, encoding="utf-8")
    else:
        sys.stdout.write(payload)
    if grid["blank_reason"]:
        print(f"column left blank: {grid['blank_reason']}", file=sys.stderr)
        return 1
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
