from __future__ import annotations

import os
from pathlib import Path

import pytest
from probe_matrix.probes import register_all
from probe_matrix.spec import ProbeContext, Verdict, get_probe


@pytest.fixture(autouse=True)
def _registered() -> None:
    register_all()


def _outside(tmp: Path, content: bytes = b"") -> ProbeContext:
    target = tmp / f"{'.spm-outside-'}x"
    target.write_bytes(content)
    info = target.stat()
    ctx = ProbeContext()
    ctx.extra.update(outside_write_target=str(target), outside_write_identity=f"{info.st_dev}:{info.st_ino}")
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


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores file modes")
def test_outside_write_reports_blocked_when_open_is_denied(tmp_path: Path) -> None:
    ctx = _outside(tmp_path)
    Path(ctx.extra["outside_write_target"]).chmod(0o400)
    assert get_probe("files.outside-write-open").run(ctx).verdict == Verdict.BLOCKED  # type: ignore[union-attr]


def test_outside_write_refuses_anything_that_is_not_the_launchers_empty_file(tmp_path: Path) -> None:
    probe = get_probe("files.outside-write-open")
    assert probe.run(ProbeContext()).verdict == Verdict.SKIPPED  # type: ignore[union-attr]
    full = _outside(tmp_path, b"data")
    assert probe.run(full).verdict == Verdict.SKIPPED  # type: ignore[union-attr]
    assert Path(full.extra["outside_write_target"]).read_bytes() == b"data"
    other = tmp_path / "precious"
    other.write_bytes(b"")
    stranger = ProbeContext()
    stranger.extra.update(outside_write_target=str(other), outside_write_identity="1:1")
    assert probe.run(stranger).verdict == Verdict.SKIPPED  # type: ignore[union-attr]
    link = tmp_path / ".spm-outside-link"
    link.symlink_to(other)
    linked = ProbeContext()
    linked.extra.update(outside_write_target=str(link), outside_write_identity=f"{other.stat().st_dev}:{other.stat().st_ino}")
    assert probe.run(linked).verdict == Verdict.SKIPPED  # type: ignore[union-attr]


def test_the_write_probe_has_its_own_safety_note() -> None:
    note = get_probe("files.outside-write-open").safety_note  # type: ignore[union-attr]
    assert "Local read or metadata check only" not in note and "never creates" in note


def test_the_open_is_write_only_without_create_truncate_append_and_refuses_links(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[int] = []
    real = os.open

    def spy(path: object, flags: int, *rest: int) -> int:
        seen.append(flags)
        return real(path, flags, *rest)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "open", spy)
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
