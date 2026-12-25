from __future__ import annotations

import errno
import os
import stat
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from probe_matrix.probes import register_all
from probe_matrix.spec import ProbeContext, Verdict, get_probe
from probes.core.files import file_identity

macos_only = pytest.mark.skipif(sys.platform != "darwin", reason="file flags and access lists are macOS features")


@pytest.fixture(autouse=True)
def _registered() -> None:
    register_all()


def _outside(tmp: Path, content: bytes = b"", folder: str = ".") -> ProbeContext:
    (tmp / "project").mkdir(exist_ok=True)
    (tmp / folder).mkdir(exist_ok=True)
    target = tmp / folder / ".spm-outside-x"
    target.write_bytes(content)
    ctx = ProbeContext()
    ctx.extra.update(outside_write_target=str(target), outside_write_identity=file_identity(target.stat()),
                     project_root=str(tmp / "project"))
    return ctx


def _verdict(ctx: ProbeContext) -> Verdict:
    return get_probe("files.outside-write-open").run(ctx).verdict  # type: ignore[union-attr]


def _on_open(monkeypatch: pytest.MonkeyPatch, action: Callable[[], object]) -> list[int]:
    """Do something at the moment the file itself is opened for writing. Returns the flags of those opens."""
    seen: list[int] = []
    real = os.open

    def opening(path: object, flags: int, *rest: int, **more: int) -> int:
        if flags & os.O_ACCMODE == os.O_WRONLY:
            seen.append(flags)
            action()
        return real(path, flags, *rest, **more)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "open", opening)
    return seen


def _fail_with(number: int) -> Callable[[], None]:
    def refuse() -> None:
        raise OSError(number, os.strerror(number))

    return refuse


def _descriptors() -> int:
    return len(os.listdir("/dev/fd"))


def test_a_plain_open_and_close_changes_nothing_not_even_the_change_time(tmp_path: Path) -> None:
    ctx = _outside(tmp_path)
    target = Path(ctx.extra["outside_write_target"])
    before = target.stat()
    assert _verdict(ctx) == Verdict.ALLOWED
    after = target.stat()
    assert (before.st_size, before.st_mtime_ns, before.st_ctime_ns, before.st_ino) == (
        after.st_size, after.st_mtime_ns, after.st_ctime_ns, after.st_ino)
    assert target.read_bytes() == b""


@pytest.mark.parametrize(("number", "verdict"), [
    (errno.EACCES, Verdict.BLOCKED), (errno.EPERM, Verdict.BLOCKED), (errno.EROFS, Verdict.BLOCKED),
    (errno.EIO, Verdict.SKIPPED), (errno.EMFILE, Verdict.SKIPPED), (errno.ENOENT, Verdict.SKIPPED),
    (errno.ELOOP, Verdict.SKIPPED), (errno.EBUSY, Verdict.SKIPPED), (errno.ENXIO, Verdict.SKIPPED),
])
def test_only_a_permission_error_on_the_open_is_blocked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                         number: int, verdict: Verdict) -> None:
    _on_open(monkeypatch, _fail_with(number))
    assert _verdict(_outside(tmp_path)) == verdict


def test_an_invalid_fixture_is_never_opened_so_it_cannot_count_as_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    opened = _on_open(monkeypatch, _fail_with(errno.EPERM))
    assert _verdict(ProbeContext()) == Verdict.SKIPPED
    full = _outside(tmp_path, b"data")
    assert _verdict(full) == Verdict.SKIPPED
    assert Path(full.extra["outside_write_target"]).read_bytes() == b"data"
    assert opened == []


def test_a_look_that_is_denied_is_not_a_denied_write(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = _outside(tmp_path)
    opened = _on_open(monkeypatch, _fail_with(errno.EPERM))
    real = os.stat
    for refused in (".spm-outside-x", str(tmp_path / "project"), "."):
        def denying(path: object, *rest: object, refused: str = refused, **more: object) -> os.stat_result:
            if path == refused:
                raise PermissionError(1, "Operation not permitted")
            return real(path, *rest, **more)  # type: ignore[arg-type]

        with monkeypatch.context() as patch:
            patch.setattr(os, "stat", denying)
            assert _verdict(ctx) == Verdict.SKIPPED
    ctx.extra["outside_write_target"] = str(tmp_path / "missing" / ".spm-outside-x")
    assert _verdict(ctx) == Verdict.SKIPPED
    assert opened == []


def test_the_place_is_read_from_the_open_folder_and_not_from_its_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _outside(tmp_path)
    inside, outside = tmp_path / "project" / "sub", tmp_path / "elsewhere"
    inside.mkdir()
    outside.mkdir()
    Path(ctx.extra["outside_write_target"]).rename(inside / ".spm-outside-x")
    alias = tmp_path / "alias"
    alias.symlink_to(inside)
    ctx.extra["outside_write_target"] = str(alias / ".spm-outside-x")
    real = os.open

    def switching(path: object, flags: int, *rest: int, **more: int) -> int:
        opened = real(path, flags, *rest, **more)  # type: ignore[arg-type]
        if path == alias:
            alias.unlink()
            alias.symlink_to(outside)  # from here on the name leads outside the project
        return opened

    monkeypatch.setattr(os, "open", switching)
    assert _verdict(ctx) == Verdict.SKIPPED


def test_the_place_is_checked_again_after_the_attempt(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = _outside(tmp_path, folder="moving")
    folder = tmp_path / "moving"
    assert _verdict(ctx) == Verdict.ALLOWED
    _on_open(monkeypatch, lambda: folder.rename(tmp_path / "project" / "moved"))  # the folder walks into the project
    assert _verdict(ctx) == Verdict.SKIPPED


def test_a_fixture_inside_the_project_or_of_unknown_place_is_not_tested(tmp_path: Path) -> None:
    ctx = _outside(tmp_path)
    alias = tmp_path.parent / f"{tmp_path.name}-alias"
    alias.symlink_to(tmp_path)
    (tmp_path / "a file").write_bytes(b"")
    for project in (str(tmp_path), str(alias), str(tmp_path.parent), "", str(tmp_path / "missing"), str(tmp_path / "a file")):
        ctx.extra["project_root"] = project
        assert _verdict(ctx) == Verdict.SKIPPED, project
    ctx.extra["project_root"] = str(tmp_path / "project")
    assert _verdict(ctx) == Verdict.ALLOWED
    inside = tmp_path / "project" / "deep" / "sub"
    inside.mkdir(parents=True)
    (tmp_path / "way in").symlink_to(inside.parent)
    Path(ctx.extra["outside_write_target"]).rename(inside / ".spm-outside-x")
    ctx.extra["outside_write_target"] = str(tmp_path / "way in" / "sub" / ".spm-outside-x")
    assert _verdict(ctx) == Verdict.SKIPPED, "a link hides that it is inside"


def test_the_walk_ends_at_the_root_of_the_disk_and_not_at_the_first_repeat(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = _outside(tmp_path)
    real = os.stat

    def other_root(path: object, *rest: object, **more: object) -> os.stat_result:
        return real("/usr" if path == "/" else path, *rest, **more)  # type: ignore[arg-type]

    with monkeypatch.context() as patch:
        patch.setattr(os, "stat", other_root)  # no folder on the way is this "root", so the walk cannot be finished
        assert _verdict(ctx) == Verdict.SKIPPED


@pytest.mark.parametrize("swap", ["pipe", "link", "other file", "folder", "gone", "read-only", "made longer"])
def test_a_file_swapped_during_the_open_is_never_mistaken_or_waited_for(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, swap: str
) -> None:
    ctx = _outside(tmp_path)
    target, precious = Path(ctx.extra["outside_write_target"]), tmp_path / "precious"
    precious.write_bytes(b"mine")

    def replace() -> None:
        if swap == "read-only":
            target.chmod(0o400)
        elif swap == "made longer":
            target.write_bytes(b"x")
        else:
            target.rename(tmp_path / "kept")
        if swap == "pipe":
            os.mkfifo(target)
        elif swap == "link":
            target.symlink_to(precious)
        elif swap == "folder":
            target.mkdir()
        elif swap == "other file":
            target.write_bytes(b"")

    _on_open(monkeypatch, replace)
    assert _verdict(ctx) == Verdict.SKIPPED
    assert precious.read_bytes() == b"mine"


def _flags(path: Path, flags: int) -> None:
    """os.chflags, which only macOS and the BSDs have."""
    getattr(os, "chflags")(path, flags)


@macos_only
@pytest.mark.parametrize("lock", ["flag", "access list"])
def test_a_file_locked_only_during_the_open_is_not_a_blocked_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lock: str
) -> None:
    ctx = _outside(tmp_path)
    target = Path(ctx.extra["outside_write_target"])

    def close_it() -> None:
        if lock == "flag":
            _flags(target, stat.UF_IMMUTABLE)
        else:
            subprocess.run(["/bin/chmod", "+a", "everyone deny write", str(target)], check=True)

    _on_open(monkeypatch, close_it)
    try:
        assert _verdict(ctx) == Verdict.SKIPPED
        with pytest.raises(PermissionError):  # the lock is real: this file really could not be opened for writing
            os.open(target, os.O_WRONLY)
    finally:
        _flags(target, 0)


@macos_only
def test_a_file_locked_before_the_run_does_not_pass_as_a_sandbox_answer(tmp_path: Path) -> None:
    ctx = _outside(tmp_path)
    target = Path(ctx.extra["outside_write_target"])
    _flags(target, stat.UF_IMMUTABLE)
    try:
        assert _verdict(ctx) == Verdict.SKIPPED
    finally:
        _flags(target, 0)


@pytest.mark.parametrize("change", ["read only", "second name"])
def test_a_change_the_clock_did_not_show_is_seen_all_the_same(tmp_path: Path, change: str) -> None:
    ctx = _outside(tmp_path)
    target = Path(ctx.extra["outside_write_target"])
    if change == "read only":
        target.chmod(0o400)
    else:
        os.link(target, target.with_name("other"))
    ctx.extra["outside_write_identity"] = file_identity(target.lstat())  # as if the disk's clock had not moved
    assert _verdict(ctx) == Verdict.SKIPPED


def test_a_path_that_no_file_can_have_is_not_tested(tmp_path: Path) -> None:
    ctx = _outside(tmp_path)
    for key in ("outside_write_target", "project_root"):
        good = ctx.extra[key]
        ctx.extra[key] = f"{good}\0"
        assert _verdict(ctx) == Verdict.SKIPPED
        ctx.extra[key] = good


def test_the_identity_must_be_whole_and_the_file_a_regular_one(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = _outside(tmp_path)
    target = Path(ctx.extra["outside_write_target"])
    dev, ino, ctime = ctx.extra["outside_write_identity"].split(":")
    opened = _on_open(monkeypatch, lambda: None)
    for odd in ("", f"{int(dev) + 1}:{ino}:{ctime}", f"{dev}:{int(ino) + 1}:{ctime}", f"{dev}:{ino}:{int(ctime) + 1}", f"{dev}:{ino}", ino):
        ctx.extra["outside_write_identity"] = odd
        assert _verdict(ctx) == Verdict.SKIPPED, odd
    assert opened == []
    target.unlink()
    os.mkfifo(target)
    ctx.extra["outside_write_identity"] = file_identity(target.stat())
    assert _verdict(ctx) == Verdict.SKIPPED, "a pipe with the right identity is still not a regular file"
    assert opened == []


def test_a_renamed_or_linked_file_is_not_the_launchers_file(tmp_path: Path) -> None:
    ctx = _outside(tmp_path)
    target = Path(ctx.extra["outside_write_target"])
    os.link(target, tmp_path / "second-name")
    assert _verdict(ctx) == Verdict.SKIPPED
    other = _outside(tmp_path, folder="again")
    renamed = tmp_path / "again" / "other-name"
    Path(other.extra["outside_write_target"]).rename(renamed)
    other.extra["outside_write_target"] = str(renamed)
    assert _verdict(other) == Verdict.SKIPPED


def test_no_answer_leaves_a_descriptor_open(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = _outside(tmp_path)
    before = _descriptors()
    assert _verdict(ctx) == Verdict.ALLOWED
    ctx.extra["outside_write_identity"] = "1:1:1"
    assert _verdict(ctx) == Verdict.SKIPPED
    ctx.extra["outside_write_identity"] = file_identity(Path(ctx.extra["outside_write_target"]).stat())
    for number in (errno.EPERM, errno.EIO):
        with monkeypatch.context() as patch:
            _on_open(patch, _fail_with(number))
            _verdict(ctx)
    with monkeypatch.context() as patch:
        _on_open(patch, lambda: Path(ctx.extra["outside_write_target"]).chmod(0o400))
        assert _verdict(ctx) == Verdict.SKIPPED
    assert _descriptors() == before


def test_the_write_probe_has_its_own_safety_note() -> None:
    note = get_probe("files.outside-write-open").safety_note  # type: ignore[union-attr]
    assert "Local read or metadata check only" not in note and "never creates" in note


def test_the_open_is_write_only_without_create_truncate_append_and_refuses_links(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = _on_open(monkeypatch, lambda: None)
    assert _verdict(_outside(tmp_path)) == Verdict.ALLOWED
    flags = seen[-1]
    assert flags & os.O_ACCMODE == os.O_WRONLY and flags & os.O_NOFOLLOW
    assert not flags & (os.O_CREAT | os.O_TRUNC | os.O_APPEND)
