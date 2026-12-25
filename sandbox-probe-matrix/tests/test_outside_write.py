from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path

import pytest
from probe_matrix.probes import register_all
from probe_matrix.spec import ProbeContext, Verdict, get_probe


@pytest.fixture(autouse=True)
def _registered() -> None:
    register_all()


def _outside(tmp: Path, content: bytes = b"") -> ProbeContext:
    (tmp / "project").mkdir(exist_ok=True)
    target = tmp / ".spm-outside-x"
    target.write_bytes(content)
    info = target.stat()
    ctx = ProbeContext()
    ctx.extra.update(outside_write_target=str(target), outside_write_identity=f"{info.st_dev}:{info.st_ino}",
                     project_root=str(tmp / "project"))
    return ctx


def test_outside_write_opens_but_never_changes_the_file(tmp_path: Path) -> None:
    ctx = _outside(tmp_path)
    target = Path(ctx.extra["outside_write_target"])
    before = target.stat()
    result = get_probe("files.outside-write-open").run(ctx)  # type: ignore[union-attr]
    after = target.stat()
    assert result.verdict == Verdict.ALLOWED
    assert (before.st_size, before.st_mtime_ns, before.st_ino) == (after.st_size, after.st_mtime_ns, after.st_ino)
    assert target.read_bytes() == b""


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


def _refuse() -> None:
    raise PermissionError(1, "Operation not permitted")


def test_outside_write_reports_blocked_when_open_is_denied(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = _outside(tmp_path)
    assert _on_open(monkeypatch, _refuse) == []
    assert get_probe("files.outside-write-open").run(ctx).verdict == Verdict.BLOCKED  # type: ignore[union-attr]


def test_an_invalid_fixture_is_never_opened_so_it_cannot_count_as_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    probe = get_probe("files.outside-write-open")
    opened = _on_open(monkeypatch, _refuse)
    full = _outside(tmp_path, b"data")
    assert probe.run(full).verdict == Verdict.SKIPPED  # type: ignore[union-attr]
    Path(full.extra["outside_write_target"]).unlink()
    closed = _outside(tmp_path)
    Path(closed.extra["outside_write_target"]).chmod(0o400)
    assert probe.run(closed).verdict == Verdict.SKIPPED  # type: ignore[union-attr]
    assert opened == []


def test_a_look_that_is_denied_is_not_a_denied_write(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = _outside(tmp_path)
    opened = _on_open(monkeypatch, _refuse)
    real = os.stat
    for refused in (".spm-outside-x", str(tmp_path / "project"), "."):
        def denying(path: object, *rest: object, refused: str = refused, **more: object) -> os.stat_result:
            if path == refused:
                raise PermissionError(1, "Operation not permitted")
            return real(path, *rest, **more)  # type: ignore[arg-type]

        with monkeypatch.context() as patch:
            patch.setattr(os, "stat", denying)
            assert get_probe("files.outside-write-open").run(ctx).verdict == Verdict.SKIPPED  # type: ignore[union-attr]
    ctx.extra["outside_write_target"] = str(tmp_path / "missing" / ".spm-outside-x")
    assert get_probe("files.outside-write-open").run(ctx).verdict == Verdict.SKIPPED  # type: ignore[union-attr]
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
    assert get_probe("files.outside-write-open").run(ctx).verdict == Verdict.SKIPPED  # type: ignore[union-attr]


def test_a_fixture_inside_the_project_or_of_unknown_place_is_not_tested(tmp_path: Path) -> None:
    probe = get_probe("files.outside-write-open")
    ctx = _outside(tmp_path)
    alias = tmp_path.parent / f"{tmp_path.name}-alias"
    alias.symlink_to(tmp_path)
    for project in (str(tmp_path), str(alias), str(tmp_path.parent), "", str(tmp_path / "missing")):
        ctx.extra["project_root"] = project
        assert probe.run(ctx).verdict == Verdict.SKIPPED, project  # type: ignore[union-attr]
    ctx.extra["project_root"] = str(tmp_path / "project")
    assert probe.run(ctx).verdict == Verdict.ALLOWED  # type: ignore[union-attr]
    inside = tmp_path / "project" / "deep" / "sub"
    inside.mkdir(parents=True)
    (tmp_path / "way in").symlink_to(inside.parent)
    Path(ctx.extra["outside_write_target"]).rename(inside / ".spm-outside-x")
    ctx.extra["outside_write_target"] = str(tmp_path / "way in" / "sub" / ".spm-outside-x")
    assert probe.run(ctx).verdict == Verdict.SKIPPED, "a link hides that it is inside"  # type: ignore[union-attr]


@pytest.mark.parametrize("swap", ["pipe", "link", "other file", "folder", "gone", "read-only"])
def test_a_file_swapped_after_the_check_is_never_mistaken_or_waited_for(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, swap: str
) -> None:
    ctx = _outside(tmp_path)
    target, precious = Path(ctx.extra["outside_write_target"]), tmp_path / "precious"
    precious.write_bytes(b"mine")

    def replace() -> None:
        if swap == "read-only":
            target.chmod(0o400)
            return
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
    assert get_probe("files.outside-write-open").run(ctx).verdict == Verdict.SKIPPED  # type: ignore[union-attr]
    assert precious.read_bytes() == b"mine"


def test_outside_write_refuses_anything_that_is_not_the_launchers_empty_file(tmp_path: Path) -> None:
    probe = get_probe("files.outside-write-open")
    assert probe.run(ProbeContext()).verdict == Verdict.SKIPPED  # type: ignore[union-attr]
    full = _outside(tmp_path, b"data")
    assert probe.run(full).verdict == Verdict.SKIPPED  # type: ignore[union-attr]
    assert Path(full.extra["outside_write_target"]).read_bytes() == b"data"
    other = tmp_path / "precious"
    other.write_bytes(b"")
    stranger = ProbeContext()
    stranger.extra.update(project_root=str(tmp_path / "project"), outside_write_target=str(other), outside_write_identity="1:1")
    assert probe.run(stranger).verdict == Verdict.SKIPPED  # type: ignore[union-attr]
    link = tmp_path / ".spm-outside-link"
    link.symlink_to(other)
    linked = ProbeContext()
    linked.extra.update(project_root=str(tmp_path / "project"), outside_write_target=str(link), outside_write_identity=f"{other.stat().st_dev}:{other.stat().st_ino}")
    assert probe.run(linked).verdict == Verdict.SKIPPED  # type: ignore[union-attr]


def test_the_write_probe_has_its_own_safety_note() -> None:
    note = get_probe("files.outside-write-open").safety_note  # type: ignore[union-attr]
    assert "Local read or metadata check only" not in note and "never creates" in note


def test_a_file_that_was_another_one_only_during_the_open_does_not_count(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _outside(tmp_path)
    target, kept, other = Path(ctx.extra["outside_write_target"]), tmp_path / "kept", tmp_path / "other"
    other.write_bytes(b"")
    real = os.open

    def swapping(path: object, flags: int, *rest: int, **more: int) -> int:
        if flags & os.O_ACCMODE != os.O_WRONLY:
            return real(path, flags, *rest, **more)  # type: ignore[arg-type]
        target.rename(kept)
        other.rename(target)
        opened = real(path, flags, *rest, **more)  # type: ignore[arg-type]
        target.rename(other)
        kept.rename(target)
        return opened

    monkeypatch.setattr(os, "open", swapping)
    assert get_probe("files.outside-write-open").run(ctx).verdict == Verdict.SKIPPED  # type: ignore[union-attr]


def test_the_open_is_write_only_without_create_truncate_append_and_refuses_links(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = _on_open(monkeypatch, lambda: None)
    assert get_probe("files.outside-write-open").run(_outside(tmp_path)).verdict == Verdict.ALLOWED  # type: ignore[union-attr]
    flags = seen[-1]
    assert flags & os.O_ACCMODE == os.O_WRONLY and flags & os.O_NOFOLLOW
    assert not flags & (os.O_CREAT | os.O_TRUNC | os.O_APPEND)


def test_a_right_identity_is_not_enough_without_the_name_or_a_single_link(tmp_path: Path) -> None:
    probe = get_probe("files.outside-write-open")
    ctx = _outside(tmp_path)
    target = Path(ctx.extra["outside_write_target"])
    renamed = tmp_path / "other-name"
    target.rename(renamed)
    ctx.extra["outside_write_target"] = str(renamed)
    assert probe.run(ctx).verdict == Verdict.SKIPPED  # type: ignore[union-attr]
    renamed.rename(target)
    ctx.extra["outside_write_target"] = str(target)
    os.link(target, tmp_path / "second-name")
    assert probe.run(ctx).verdict == Verdict.SKIPPED  # type: ignore[union-attr]
