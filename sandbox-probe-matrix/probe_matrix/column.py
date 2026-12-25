"""Measure one column through a launcher and a measuring child.

What this measures: what a cooperative agent's sandbox lets a program do. It is not a defence
against a hostile agent. Anything that can write in the project folder during the run could
fake a column.

The launcher (outside any sandbox) makes a folder of its own for each run, with the fixtures in
it, and gives the child a random run id. An adapter runs the child. The child runs the controls,
then the tests, and creates the result file in the run's folder with mode "x", so an older or
foreign file there is refused, and writes the run id into it. The launcher reads that file, then
looks at the fixtures again. Three controls: an open file and a mode-0 file (plain file
permissions, which pass with or without a sandbox) and a denied file, which the launcher makes
readable and a confined column's settings are told to hide. Only the denied file shows that
confinement was on; a plain shell must read it as open. The launcher reads the denied file and
the list of fixtures itself when the child has ended, and leaves the column blank if either
changed. The shell adapter runs the child directly.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol, TextIO

from probe_matrix import guess
from probe_matrix.runner import ShellAdapter, _run, modes_for
from probe_matrix.safety import UnsafeEnvironment, assert_safe_environment
from probe_matrix.spec import (
    SCHEMA, Category, HostIdentityUnavailable, ProbeContext, ProbeResult, ResultRejected, all_probes, host_fingerprint,
)
from probes.core.files import file_identity

RUN_ENV = "SPM_RUN"
CHILD_TIMEOUT = 120.0
_OPEN_TEXT = "ok"
_DENIED_TEXT = "hidden by the sandbox, if there is one"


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


@contextmanager
def _signals(handler: Any, wanted: Sequence[int] = (signal.SIGTERM, signal.SIGHUP)) -> Iterator[None]:
    """Use `handler` for these signals, then put the old ones back. Nothing is installed off the main thread."""
    try:
        before = [signal.signal(n, handler) for n in wanted]
    except ValueError:
        yield
        return
    try:
        yield
    finally:
        for number, old in zip(wanted, before, strict=True):
            signal.signal(number, old)


def _stop(number: int, _frame: object) -> None:
    raise SystemExit(128 + number)


class Fixtures:
    """Files the launcher makes before the child starts, and removes afterwards.

    Both folders hold a `.gitignore` with `*`, so a run that is killed outright leaves
    nothing that git shows.
    """

    def __init__(self, project: str) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix=".spm-col-", dir=project))
        self.outside_dir: Path | None = None
        try:
            self._make()
        except BaseException:
            self.cleanup()
            raise

    def _make(self) -> None:
        (self.dir / ".gitignore").write_text("*\n")
        manifest: dict[str, str] = {"workdir": str(self.dir), "project_root": str(self.dir.parent.resolve())}
        (self.dir / "control-open").write_text(_OPEN_TEXT)
        shut = self.dir / "control-shut"
        shut.write_text("closed")
        shut.chmod(0)
        (self.dir / "control-denied").write_text(_DENIED_TEXT)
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
            (self.outside_dir / ".gitignore").write_text("*\n")
            fd, name = tempfile.mkstemp(prefix=".spm-outside-", dir=self.outside_dir)
            os.close(fd)
            manifest["outside_write_target"] = name
            manifest["outside_write_identity"] = file_identity(os.stat(name))
        except OSError:
            pass  # the write test then reports "not tested"
        self.manifest = self.dir / "manifest.json"
        self.manifest_text = json.dumps(manifest)
        self.manifest.write_text(self.manifest_text)

    def changed_during_run(self) -> str:
        """Words for what the child changed that it should not have, or ''."""
        def read(path: Path) -> str | None:
            try:
                return path.read_text()
            except (OSError, ValueError):
                return None

        if read(self.manifest) != self.manifest_text:
            return "the list of control files was changed during the run"
        if read(self.dir / "control-denied") != _DENIED_TEXT:
            return "the launcher could not read the denied-file control as it made it after the run, so its answer cannot count"
        return ""

    def cleanup(self) -> None:
        """Removing a file needs no permission on the file, so nothing is changed first. Signals wait until it is done."""
        with _signals(signal.SIG_IGN, (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)):
            shutil.rmtree(self.dir, ignore_errors=True)
            if self.outside_dir is not None:
                shutil.rmtree(self.outside_dir, ignore_errors=True)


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
    run = os.environ.pop(RUN_ENV, "")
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
        "run": run, "controls": controls, "blank_reason": reason, "denied_read": denied_read(manifest),
        "results": [r.to_json() for r in results],
    }
    with out.open("x", encoding="utf-8") as handle:  # an older or foreign file there is refused
        json.dump(body, handle)
    return 0


# ---- launcher -----------------------------------------------------------------

def _read_result(path: Path, run: str) -> dict[str, Any]:
    try:
        doc = json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise ResultRejected("no result file was written") from exc
    if not isinstance(doc, dict) or doc.get("run") != run:
        raise ResultRejected("the result file is not from this run")
    shapes = {"controls": dict, "blank_reason": str, "denied_read": str, "results": list}
    if any(not isinstance(doc.get(key), kind) for key, kind in shapes.items()):
        raise ResultRejected("the result file does not have the expected shape")
    return doc


def measure(adapter: ColumnAdapter, project: str | None = None, guess_sha: str | None = None) -> dict[str, Any]:
    """Run one column. Raises ResultRejected if the result cannot be used."""
    assert_safe_environment(args=[])
    label = adapter.label()
    if label["mode"] not in modes_for(label["harness"]):
        raise ValueError("unknown mode for selected harness")
    expected = label.get("denied_expected", "shut")
    run = secrets.token_hex(16)
    project = project or os.getcwd()
    fixtures: Fixtures | None = None
    with _signals(_stop):
        try:
            fixtures = Fixtures(project)
            out = fixtures.dir / "result.json"
            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), RUN_ENV: run, "SPM_LABEL": json.dumps(label)}
            argv = [sys.executable, "-I", "-m", "probe_matrix", "child",
                    "--manifest", str(fixtures.manifest), "--out", str(out)]
            adapter.execute(argv, env, str(fixtures.dir))
            body = _read_result(out, run)
            changed = fixtures.changed_during_run()
        finally:
            if fixtures is not None:
                fixtures.cleanup()
    controls = {**body["controls"], "denied": "pass" if body["denied_read"] == expected else "fail"}
    reason = changed or body["blank_reason"] or blank_reason(controls, expected)
    grid: dict[str, Any] = {
        "schema": SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "harness": label["harness"], "mode": label["mode"], "version": label["version"],
        "settings": label["settings"],
        "host_fingerprint": host_fingerprint(),
        "controls": controls, "denied_expected": expected, "denied_read": body["denied_read"],
        "blank_reason": reason,
        "results": [] if reason else body["results"],
    }
    if guess_sha:
        grid["guess_sha256"] = guess_sha
    return grid


# ---- command line -------------------------------------------------------------

def _create(path: Path) -> TextIO:
    """Make the output file now, so a run is never lost at the end and nothing is overwritten."""
    try:
        return path.open("x", encoding="utf-8")
    except FileExistsError as exc:
        raise guess.GuessError("the output file already exists; not overwriting it") from exc
    except OSError as exc:
        raise guess.GuessError("the output file cannot be created there") from exc


def _column(parsed: argparse.Namespace) -> int:
    if parsed.out and guess.inside_git(parsed.out):
        raise guess.GuessError("keep the result outside any git repository: it shows this Mac's results")
    sheet = Path(parsed.guess_sheet) if parsed.guess_sheet else None
    sha = guess.require_recorded_guess(sheet) if parsed.harness != "shell" or sheet else None
    adapter = adapter_for(parsed.harness)
    if adapter is None:
        print("this column does not exist", file=sys.stderr)
        return 2
    sink = _create(parsed.out) if parsed.out else None
    try:
        grid = measure(adapter, guess_sha=sha)
    except BaseException:
        if sink is not None:
            sink.close()
            parsed.out.unlink(missing_ok=True)
        raise
    payload = json.dumps(grid, indent=2) + "\n"
    if sink is None:
        sys.stdout.write(payload)
    else:
        with sink:
            sink.write(payload)
    if grid["blank_reason"]:
        print(f"column left blank: {grid['blank_reason']}", file=sys.stderr)
        return 1
    return 0


def main(args: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(prog="spm")
    commands = parser.add_subparsers(dest="command", required=True)
    c = commands.add_parser("column", help="measure one column and write its grid")
    c.add_argument("--harness", default="shell")
    c.add_argument("--guess-sheet", type=Path, default=os.environ.get("SPM_GUESS_SHEET") or None)
    c.add_argument("--out", type=Path, help="a new file; an existing one is never overwritten")
    k = commands.add_parser("child", help="internal: the measuring process")
    k.add_argument("--manifest", type=Path, required=True)
    k.add_argument("--out", type=Path, required=True)
    parsed = parser.parse_args(list(args))
    try:
        if parsed.command == "child":
            return child_main(parsed.manifest, parsed.out)
        return _column(parsed)
    except guess.GuessError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    except (ResultRejected, UnsafeEnvironment, HostIdentityUnavailable) as exc:
        print(f"column failed: {exc}", file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(f"column failed: a program it needs was not found ({os.path.basename(str(exc.filename or 'unknown'))})", file=sys.stderr)
        return 2
    except subprocess.TimeoutExpired:
        print("column failed: the run took too long and was stopped", file=sys.stderr)
        return 2
