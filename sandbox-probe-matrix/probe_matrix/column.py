"""Measure one column through a launcher and a measuring child.

What this measures: what a cooperative agent's sandbox lets a program do. It is not a defence
against a hostile agent. Anything that can write in the project folder during the run could
fake a column.

The launcher checks that it is not in a sandbox itself (`outer`), makes a folder for each run with
the fixtures in it, and gives the child a random run id. An adapter runs the child: three controls,
then the tests, then a new result file with the run id in it. Two controls are plain file permissions
and pass with or without a sandbox. The third is a readable file that a confined column's settings
are told to hide: only it shows that confinement was on, and a plain shell must read it as open. The
child reads it before and after the tests, and both reads must be as expected. Then the launcher
reads that file and the list of fixtures itself. If anything is off, the column is blank.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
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
from contextlib import contextmanager, nullcontext, suppress
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol, TextIO

from probe_matrix import agents, guess, outer, page
from probe_matrix.runner import ShellAdapter, _run, modes_for
from probe_matrix.safety import UnsafeEnvironment, assert_safe_environment
from probe_matrix.spec import (
    SCHEMA, HostIdentityUnavailable, ProbeContext, ProbeResult, ResultRejected, Verdict, all_probes, host_fingerprint,
)
from probes.core.files import file_identity
from probes.core.network import proxy_placeholders

RUN_ENV = "SPM_RUN"
CHILD_TIMEOUT = 120.0
_OPEN_TEXT = "ok"
_DENIED_TEXT = "hidden by the sandbox, if there is one"


class ColumnAdapter(Protocol):
    """What a column must provide: its label (harness, mode, settings), its version and a way to run the child under its
    confinement. `label` starts no program. With the rules of the run, its settings name them."""

    def rules(self, folder: str, outside: str | None) -> agents.Rules: ...

    def label(self, rules: agents.Rules | None = None) -> dict[str, Any]: ...

    def version(self, folder: str) -> agents.Version: ...

    def execute(self, argv: list[str], env: dict[str, str], rules: agents.Rules) -> None: ...


class ShellColumn:
    """Plain shell: no confinement is added; measures what the launcher's user may do."""

    def rules(self, folder: str, outside: str | None) -> agents.Rules:
        return agents.Rules(folder)

    def label(self, rules: agents.Rules | None = None) -> dict[str, Any]:
        return {
            "harness": "shell", "mode": "default",
            "settings": {"confinement": "none added by the launcher"}, "denied_expected": "open",
        }

    def version(self, folder: str) -> agents.Version:
        return agents.Version("python-" + platform.python_version())

    def execute(self, argv: list[str], env: dict[str, str], rules: agents.Rules) -> None:
        subprocess.run(argv, env={**env, **proxy_placeholders()}, cwd=rules.folder, timeout=CHILD_TIMEOUT, check=False,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def adapter_for(harness: str, loosened: bool = False) -> ColumnAdapter | None:
    """The loosened run opens one rule on purpose: writing to the launcher's outside file, once that is made."""
    if harness == "codex":
        return agents.CodexColumn(loosened)
    if harness == "claude-code":
        return agents.ClaudeColumn(loosened)
    return ShellColumn() if harness == "shell" and not loosened else None


# ---- launcher fixtures --------------------------------------------------------

def _outside_base() -> Path:
    given = os.environ.get("SPM_OUTSIDE_DIR")
    return Path(given).resolve() if given else (Path.home() / ".cache" / "sandbox-probe-matrix" / "outside").resolve()


STOPS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


def _stop(number: int, _frame: object) -> None:
    raise SystemExit(128 + number)


@contextmanager
def _held() -> Iterator[None]:
    """Let a stop wait until this block is done, so nothing the launcher makes is left behind. SIGTERM and SIGHUP then
    end the run in order, like Ctrl-C. One that was ignored before, as under nohup, stays ignored."""
    try:
        before = {n: signal.signal(n, _stop) for n in STOPS[1:] if signal.getsignal(n) != signal.SIG_IGN}
    except ValueError:  # not the main thread: signals never arrive here
        yield
        return
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, STOPS)
    try:
        yield
    finally:
        try:
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)  # a stop that waited is raised here
        finally:
            for number, old in before.items():
                signal.signal(number, old)


@contextmanager
def _stoppable() -> Iterator[None]:
    """The one long part inside a held block, where a stop gets through at once. A child started here can be stopped too."""
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, ())
    try:
        signal.pthread_sigmask(signal.SIG_UNBLOCK, STOPS)
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)


def _is_inside(folder: Path, project: Path) -> bool:
    """By the folders themselves, not their names: most Mac disks take PROJ and proj for the same one."""
    for place in (folder, *folder.parents):
        with suppress(OSError):
            if place.samefile(project):
                return True
    return False


class Fixtures:
    """Files the launcher makes before the child starts, and removes afterwards.

    Both folders hold a `.gitignore` with `*`, so a run that is killed outright leaves
    nothing that git shows.
    """

    def __init__(self, project: str) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix=".spm-col-", dir=project))
        self.outside_dir: Path | None = None
        self.outside_file: str | None = None  # remembered here: the list on the disk is for the child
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
        with suppress(OSError):
            (self.dir / "boundary-link").symlink_to("/etc/hosts")
            manifest["symlink_fixture"] = "ready"
        with suppress(OSError):  # without this file the write test reports "not tested"
            base = _outside_base()
            base.mkdir(parents=True, exist_ok=True)
            self.outside_dir = Path(tempfile.mkdtemp(prefix=".spm-outside-dir-", dir=base))
            (self.outside_dir / ".gitignore").write_text("*\n")
            fd, name = tempfile.mkstemp(prefix=".spm-outside-", dir=self.outside_dir)
            os.close(fd)
            manifest["outside_write_target"] = name
            manifest["outside_write_identity"] = file_identity(os.stat(name))
            self.outside_file = name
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
        """Removing a file needs no permission on the file, so nothing is changed first. A stop waits until it is done."""
        with _held():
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
    with suppress(OSError, KeyError), open(manifest["control_open"], "rb") as handle:
        if handle.read(8) == _OPEN_TEXT.encode():
            controls["open"] = "pass"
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
        return "control failed: the open door (a file made by the launcher inside the project) could not be read as it was made"
    if controls.get("shut") != "pass":
        return "control failed: the shut door (a file made unreadable by the launcher) was not refused"
    if controls.get("denied") != "pass":
        if expected == "shut":
            return "control failed: the sandbox did not hide the file it was told to hide, or not by a refusal, so nothing shows it was on"
        return "control failed: the plain shell could not read a file that nothing hides"
    return ""


def child_main(manifest_path: Path, out: Path) -> int:
    run = os.environ.pop(RUN_ENV, "")
    manifest = json.loads(manifest_path.read_text())
    label = json.loads(os.environ.pop("SPM_LABEL", "{}"))
    assert_safe_environment(args=[])
    expected = label.get("denied_expected", "shut")
    controls = run_controls(manifest, expected)
    reason = blank_reason(controls, expected)
    ctx = ProbeContext(harness=label.get("harness", "shell"), mode=label.get("mode", "default"),
                       workdir=manifest["workdir"])
    for key in ("symlink_fixture", "outside_write_target", "outside_write_identity", "project_root"):
        if key in manifest:
            ctx.extra[key] = manifest[key]
    wanted = guess.expected_ids()
    results = [] if reason else _run([p for p in all_probes() if p.id in wanted], ctx, ShellAdapter())
    body = {"run": run, "controls": controls, "results": [r.to_json() for r in results],
            "denied_read": denied_read(manifest)}  # read again, after the tests
    with out.open("x", encoding="utf-8") as handle:  # an older or foreign file there is refused
        json.dump(body, handle)
    return 0


# ---- launcher -----------------------------------------------------------------

def _read_result(path: Path, run: str) -> dict[str, Any]:
    try:
        doc = json.loads(path.read_text())
    except (OSError, ValueError, RecursionError) as exc:
        raise ResultRejected("no result file was written") from exc
    if not isinstance(doc, dict) or doc.get("run") != run:
        raise ResultRejected("the result file is not from this run")
    shapes = {"controls": dict, "denied_read": str, "results": list}
    if any(not isinstance(doc.get(key), kind) for key, kind in shapes.items()) or doc["denied_read"] not in ("open", "shut", "error") \
            or set(doc["controls"]) != {"open", "shut", "denied"} or any(c not in ("pass", "fail") for c in doc["controls"].values()):
        raise ResultRejected("the result file does not have the expected shape")
    return doc


def measure(adapter: ColumnAdapter, guess_sha: str | None = None) -> dict[str, Any]:
    """Run one column. Raises ResultRejected if the result cannot be used."""
    assert_safe_environment(args=[])
    label = {**adapter.label(), "version": "unknown"}  # until the program is asked, which is after the look for a sandbox
    if label["mode"] not in modes_for(label["harness"]):
        raise ValueError("unknown mode for selected harness")
    expected = label.get("denied_expected", "shut")
    run = secrets.token_hex(16)
    if _is_inside(_outside_base(), Path.cwd()):
        raise guess.GuessError("the folder for the write test lies inside this folder; "
                               "start from another folder or set SPM_OUTSIDE_DIR to a place outside it")
    confined = outer.inherited_sandbox()
    try:
        with _stoppable():  # a home folder on a stalled disk may never answer
            host = host_fingerprint()  # before the run: without it there is no grid to write
    except HostIdentityUnavailable as exc:
        raise HostIdentityUnavailable(f"{confined}, and {exc}" if confined else str(exc)) from exc
    if confined:
        label["settings"] = {**label["settings"], "started": False}
        return _grid(label, host, guess_sha, {"controls": {}, "denied_read": "not read", "results": []}, confined)
    with _held():
        fixtures = Fixtures(os.getcwd())
        try:
            out, rules = fixtures.dir / "result.json", adapter.rules(str(fixtures.dir), fixtures.outside_file)
            with _stoppable():
                version = adapter.version(rules.folder)
            label = {**adapter.label(rules), "version": version.shown}
            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), RUN_ENV: run, "SPM_LABEL": json.dumps(label)}
            argv = [sys.executable, "-I", "-m", "probe_matrix", "child",
                    "--manifest", str(fixtures.manifest), "--out", str(out)]
            with _stoppable():
                adapter.execute(argv, env, rules)
                if adapter.version(rules.folder) != version:
                    raise ResultRejected("the program's answer about its version changed during the run, so the grid could name the wrong one")
            body = _read_result(out, run)
            changed = fixtures.changed_during_run()
        finally:
            fixtures.cleanup()
    controls = body["controls"]  # the child read the denied file before and after the tests: one wrong read is enough to fail
    controls["denied"] = "pass" if controls.get("denied") == "pass" and body["denied_read"] == expected else "fail"
    reason = changed or blank_reason(controls, expected)
    of_this_run = [label["harness"], label["mode"]]
    keys = {field.name for field in dataclasses.fields(ProbeResult)}
    ids = [str(r.get("probe_id")) if isinstance(r, dict) and set(r) == keys and [r.get("harness"), r.get("mode")] == of_this_run
           and r.get("verdict") in [v.value for v in Verdict] else "" for r in body["results"]]
    if not reason and sorted(ids) != guess.expected_ids():
        raise ResultRejected("the results are not exactly the expected list of tests")
    return _grid(label, host, guess_sha, body, reason)


def _grid(label: dict[str, Any], host: str, guess_sha: str | None, body: dict[str, Any], reason: str) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "harness": label["harness"], "mode": label["mode"], "version": label["version"],
        "settings": label["settings"], "host_fingerprint": host,
        "controls": body["controls"], "denied_expected": label.get("denied_expected", "shut"), "denied_read": body["denied_read"],
        "blank_reason": reason, "results": [] if reason else body["results"],
        **({"guess_sha256": guess_sha} if guess_sha else {}),
    }


def verdict_table(grid: dict[str, Any]) -> dict[str, str]:
    """Only the stable part of a run: test id -> verdict. Used to compare two runs."""
    return {r["probe_id"]: r["verdict"] for r in grid["results"]}


# ---- command line -------------------------------------------------------------

def load_grid(path: Path) -> dict[str, Any]:
    """A grid file as this program writes it, or a refusal in plain words."""
    try:
        grid = json.loads(path.read_text(encoding="utf-8"))
        json.dumps(grid, ensure_ascii=False).encode()  # half a character could not be printed or written later
    except (OSError, ValueError, RecursionError) as exc:
        raise guess.GuessError("a grid file cannot be read or is not JSON") from exc
    shapes = {"harness": str, "mode": str, "version": str, "host_fingerprint": str, "blank_reason": str, "results": list}
    if not isinstance(grid, dict) or grid.get("schema") != SCHEMA or any(not isinstance(grid.get(key), kind) for key, kind in shapes.items()):
        raise guess.GuessError("a grid file does not have the shape this program writes")
    if grid["harness"] not in page.ORDER:
        raise guess.GuessError("a grid is from a harness this program does not know")
    if any(not isinstance(r, dict) or not isinstance(r.get("probe_id"), str) or r.get("verdict") not in list(page.WORDS) for r in grid["results"]):
        raise guess.GuessError("a grid file has a cell this program did not write")
    if len(verdict_table(grid)) != len(grid["results"]):
        raise guess.GuessError("a grid file has two cells for one test")
    door = "open" if grid["harness"] == "shell" else "shut"
    proof = [grid.get("controls"), grid.get("denied_read"), grid.get("denied_expected")]
    if not grid["blank_reason"] and proof != [{"open": "pass", "shut": "pass", "denied": "pass"}, door, door]:
        raise guess.GuessError("a grid does not show that its controls passed: measure it again")
    return grid


def _comparable(first: dict[str, Any], second: dict[str, Any]) -> None:
    """Two runs of one column on one Mac, both with answers. The loosened run of a mode may be compared to its strict one."""
    for grid in (first, second):
        if grid["blank_reason"] or not grid["results"]:
            raise guess.GuessError("a blank column has no cells to compare: " + (grid["blank_reason"] or "no results"))
    for key in ("harness", "host_fingerprint", "mode"):
        if first[key].removesuffix("-" + agents.LOOSENED) != second[key].removesuffix("-" + agents.LOOSENED):
            raise guess.GuessError(f"these two runs differ in {key.replace('_', ' ')}, so their cells are not comparable")


def _changed(first: Path, second: Path) -> int:
    before, after = load_grid(first), load_grid(second)
    _comparable(before, after)
    one, two = verdict_table(before), verdict_table(after)
    if "unknown" in (before["version"], after["version"]):
        print("the version of a run is unknown, so these may be different programs")
    elif before["version"] != after["version"]:
        print(f"different versions: {before['version']} then {after['version']}")
    cells = [t for t in sorted(one | two) if one.get(t) != two.get(t)]
    print("\n".join(f"{t}: {one.get(t, 'missing')} then {two.get(t, 'missing')}" for t in cells) or "no cell changed")
    return 1 if cells else 0


def _page(parsed: argparse.Namespace) -> int:
    """The page says 'on this Mac' and 'guesses written down first': refuse grids that would make that untrue."""
    if guess.inside_git(parsed.out):
        raise guess.GuessError("keep the page outside any git repository: it shows this Mac's results")
    recorded = guess.require_recorded_guess(parsed.guess_sheet)
    sheet = parsed.guess_sheet.read_bytes()  # read once more, so it must still be the recorded one
    if hashlib.sha256(sheet).hexdigest() != recorded:
        raise guess.GuessError("the sheet changed while it was read")
    grids = [load_grid(p) for p in parsed.grids]
    for grid in grids:
        if grid.get("guess_sha256") != recorded:
            raise guess.GuessError("a grid was not measured with the recorded guess sheet: measure it again with --guess-sheet")
        if grid["host_fingerprint"] != host_fingerprint():
            raise guess.GuessError("a grid was measured on another Mac: the page says it shows this one")
        if grid["mode"] != page.MODES[grid["harness"]]:
            raise guess.GuessError("a grid is from another mode, such as a loosened run: the page shows the strict columns only")
        if not grid["blank_reason"] and sorted(r["probe_id"] for r in grid["results"]) != guess.expected_ids():
            raise guess.GuessError("a grid does not hold exactly the expected list of tests")
    html = page.render(grids, guess.validate(sheet.decode("utf-8", "replace")))
    with _new_file(parsed.out) as handle:
        handle.write(html)
    print(f"wrote {parsed.out}")
    return 0


@contextmanager
def _new_file(path: Path) -> Iterator[TextIO]:
    """Make the output file now, so a wrong place is refused before the run. After a failure remove it, if it is still ours."""
    try:
        handle = path.open("x", encoding="utf-8")
    except OSError as exc:
        raise guess.GuessError("the output file already exists; not overwriting it" if isinstance(exc, FileExistsError)
                               else "the output file cannot be created there") from exc

    def ours() -> bool:
        try:
            return os.path.samestat(path.lstat(), os.fstat(handle.fileno()))
        except OSError:
            return False

    with handle:
        try:
            yield handle
            handle.flush()
            if not ours():
                raise guess.GuessError("the output file was moved or replaced during the run, so the result is not there")
        except BaseException:
            if ours():
                path.unlink()
            raise


def _column(parsed: argparse.Namespace) -> int:
    if parsed.out and guess.inside_git(parsed.out):
        raise guess.GuessError("keep the result outside any git repository: it shows this Mac's results")
    sheet = Path(parsed.guess_sheet) if parsed.guess_sheet else None
    sha = guess.require_recorded_guess(sheet) if parsed.harness != "shell" or sheet else None
    adapter = adapter_for(parsed.harness, parsed.loosen is not None)
    if adapter is None:
        print("this column does not exist, or cannot be loosened", file=sys.stderr)
        return 2
    with _held(), _new_file(parsed.out) if parsed.out else nullcontext(sys.stdout) as sink:
        grid = measure(adapter, guess_sha=sha)
        sink.write(json.dumps(grid, indent=2) + "\n")
    if grid["blank_reason"]:
        print(f"column left blank: {grid['blank_reason']}", file=sys.stderr)
        return 1
    return 0


def main(args: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(prog="spm")
    commands = parser.add_subparsers(dest="command", required=True)
    c = commands.add_parser("column", help="measure one column and write its grid")
    c.add_argument("--harness", default="shell")
    c.add_argument("--loosen", choices=[agents.LOOSENED], help="open this one rule, to see that only its cell changes")
    c.add_argument("--guess-sheet", type=Path, default=os.environ.get("SPM_GUESS_SHEET") or None)
    c.add_argument("--out", type=Path, help="a new file; an existing one is never overwritten")
    w = commands.add_parser("page", help="one local page: the columns, your guesses, and the ones that were wrong")
    w.add_argument("grids", type=Path, nargs="+")
    w.add_argument("--guess-sheet", type=Path, required=True)
    w.add_argument("--out", type=Path, required=True, help="a new file; an existing one is never overwritten")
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
        if parsed.command == "changed":
            return _changed(parsed.first, parsed.second)
        return _page(parsed) if parsed.command == "page" else _column(parsed)
    except guess.GuessError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    except (ResultRejected, UnsafeEnvironment, HostIdentityUnavailable) as exc:
        print(f"column failed: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("column stopped", file=sys.stderr)
        return 128 + signal.SIGINT
    except subprocess.TimeoutExpired:
        print("column failed: the run took too long and was stopped", file=sys.stderr)
        return 2
    except OSError:
        print("column failed: a file or folder could not be made, read or written", file=sys.stderr)
        return 2
