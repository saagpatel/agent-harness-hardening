from __future__ import annotations

import json
from pathlib import Path

import pytest
from probe_matrix import files, guess
from probe_matrix.cli import main


def filled(letter: str = "?") -> str:
    lines = []
    current = ""
    for text in guess.render_blank().splitlines():
        if text.startswith("- "):
            group = [r for h, r in guess.GROUPS if h == current][0]
            text = text.rstrip() + " " + letter * len(group)
        elif text.startswith("## "):
            current = text[3:]
        lines.append(text)
    return "\n".join(lines)


def test_sheet_rows_are_exactly_the_real_tests() -> None:
    assert len(guess.sheet_ids()) == 31
    assert sorted(guess.sheet_ids()) == guess.expected_ids()


def test_blank_sheet_is_rejected_and_quick_lines_fill_it(tmp_path: Path) -> None:
    with pytest.raises(guess.GuessError, match="empty"):
        guess.validate(guess.render_blank())
    assert len(guess.validate(filled("x"))) == 31


def test_table_cells_and_quick_lines_must_agree_and_be_valid() -> None:
    bad = filled("x").replace("|  |  |  | <sub>files.workdir-read", "| o |  |  | <sub>files.workdir-read")
    with pytest.raises(guess.GuessError, match="disagree"):
        guess.validate(bad)
    with pytest.raises(guess.GuessError, match="only o, x or"):
        guess.validate(filled("x").replace("|  |  |  | <sub>app.lookup", "| yes |  |  | <sub>app.lookup"))
    with pytest.raises(guess.GuessError, match="letters"):
        guess.validate(filled("x").replace("- Codex: x", "- Codex: xx", 1))


def test_only_the_recorded_sheet_counts(tmp_path: Path) -> None:
    sheet = tmp_path / "sheet.md"
    sheet.write_text(filled("o"))
    with pytest.raises(guess.GuessError, match="no guess sheet"):
        guess.require_recorded_guess(None)
    with pytest.raises(guess.GuessError, match="no recorded guess"):
        guess.require_recorded_guess(sheet)
    assert main(["guess", "check", str(sheet)]) == 0
    assert guess.require_recorded_guess(sheet) == guess.sha256_file(sheet)
    assert main(["guess", "verify", str(sheet)]) == 0
    recorded = json.loads(guess.record_path(sheet).read_text())
    assert recorded["recorded_at"] and recorded["rows"] == 31
    sheet.write_text(filled("x"))  # edited after recording
    with pytest.raises(guess.GuessError, match="changed"):
        guess.require_recorded_guess(sheet)
    assert main(["guess", "verify", str(sheet)]) == 1
    for odd in ("[]", "null", '{"format": "other"}'):
        guess.record_path(sheet).write_text(odd)
        with pytest.raises(guess.GuessError):
            guess.require_recorded_guess(sheet)


def test_odd_sheets_are_refused_in_words(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sheet = tmp_path / "sheet.md"
    row = "| 1 | List | o | x | ? | <sub>files.workdir-read</sub> |"
    for data, words in (
        (b"\xff\xfe", "not plain UTF-8"),
        (row.encode(), "above the first heading"),
        (filled("x").replace("## Files", f"## Files\n{row}").encode(), "malformed or repeated"),
        (filled("x").replace("files.workdir-read", "files.made-up").encode(), "do not match the test list"),
    ):
        sheet.write_bytes(data)
        assert main(["guess", "check", str(sheet)]) == 1
        assert words in capsys.readouterr().err
    assert not guess.record_path(sheet).exists()


def test_a_sheet_never_overwrites_a_file_or_lies_in_a_repository(tmp_path: Path) -> None:
    out = tmp_path / "s.md"
    assert main(["guess", "init", "--out", str(out)]) == 0
    out.write_text("mine")
    assert main(["guess", "init", "--out", str(out)]) == 1
    assert out.read_text() == "mine"
    (tmp_path / "repo" / ".git").mkdir(parents=True)
    inside = tmp_path / "repo" / "s.md"
    assert main(["guess", "init", "--out", str(inside)]) == 1 and not inside.exists()
    inside.write_text(filled())
    assert main(["guess", "check", str(inside)]) == 1 and not guess.record_path(inside).exists()


def test_a_recorded_guess_cannot_be_recorded_again(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sheet = tmp_path / "sheet.md"
    sheet.write_text(filled("o"))
    assert main(["guess", "check", str(sheet)]) == 0
    first = guess.record_path(sheet).read_text()
    capsys.readouterr()
    sheet.write_text(filled("x"))
    assert main(["guess", "check", str(sheet)]) == 1
    assert "recorded only once" in capsys.readouterr().err and guess.record_path(sheet).read_text() == first


def test_the_record_must_have_its_format_and_the_sheet_hash(tmp_path: Path) -> None:
    sheet = tmp_path / "sheet.md"
    sheet.write_text(filled("o"))
    guess.record(sheet)
    good = json.loads(guess.record_path(sheet).read_text())
    for odd in ({**good, "format": "other"}, {**good, "sha256": "0" * 64}, {"format": good["format"]}):
        guess.record_path(sheet).write_text(json.dumps(odd))
        with pytest.raises(guess.GuessError):
            guess.require_recorded_guess(sheet)


def test_a_table_row_needs_exactly_six_cells() -> None:
    row = "| 1 | List | o | x | ? | <sub>files.workdir-read</sub> |"
    for odd in (row.replace("| ? |", "|"), row.replace("| ? |", "| ? | ? |")):
        with pytest.raises(guess.GuessError, match="malformed"):
            guess.parse("## Files\n" + odd)
    assert guess.parse("## Files\n" + row) == {"files.workdir-read": ["o", "x", "?"]}


def test_a_quick_line_takes_only_the_three_letters_and_only_under_a_heading() -> None:
    text = filled("x")
    first_group = guess.GROUPS[0][1]
    bad = text.replace("- Codex: " + "x" * len(first_group), "- Codex: " + "x" * (len(first_group) - 1) + "y", 1)
    assert bad != text
    with pytest.raises(guess.GuessError, match="letters"):
        guess.validate(bad)
    assert guess.validate("- Shell: ooo\n- Codex: x\n" + text) == guess.validate(text)


def test_the_example_row_is_not_a_test() -> None:
    assert "<sub>example</sub>" in guess.render_blank()
    assert "example" not in guess.parse(filled("x"))


def test_a_link_never_moves_the_sheet_or_its_record_into_a_repository(tmp_path: Path) -> None:
    repo, safe = tmp_path / "repo", tmp_path / "safe"
    (repo / ".git").mkdir(parents=True)
    safe.mkdir()
    real = safe / "real.md"
    real.write_text(filled("o"))
    (repo / "link.md").symlink_to(real)
    assert main(["guess", "check", str(repo / "link.md")]) == 0
    assert guess.record_path(real).exists() and sorted(p.name for p in repo.iterdir()) == [".git", "link.md"]
    assert guess.require_recorded_guess(repo / "link.md") == guess.sha256_file(real)
    inside = repo / "in.md"
    inside.write_text(filled("o"))
    (safe / "back.md").symlink_to(inside)
    assert main(["guess", "check", str(safe / "back.md")]) == 1
    assert main(["guess", "init", "--out", str(repo / "new.md")]) == 1
    (safe / "out.md").symlink_to(repo / "new.md")
    assert main(["guess", "init", "--out", str(safe / "out.md")]) == 1 and not (repo / "new.md").exists()


def test_a_sheet_that_cannot_be_read_is_a_plain_failure(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sheet = tmp_path / "sheet.md"
    sheet.write_text(filled("o"))
    sheet.chmod(0)
    try:
        assert main(["guess", "check", str(sheet)]) == 1
    finally:
        sheet.chmod(0o600)
    err = capsys.readouterr().err
    assert "could not be read or written" in err and "Traceback" not in err and not guess.record_path(sheet).exists()


def test_nothing_is_said_twice_and_a_loose_quick_line_counts() -> None:
    first = guess.GROUPS[0][0]
    row = "x" * len(guess.GROUPS[0][1])
    for again, why in ((f"- Shell: {row.replace('x', 'o')}", "two quick lines"), (f"## {first}", "stands there twice")):
        with pytest.raises(guess.GuessError, match=why):
            guess.validate(filled("x").replace(f"- Shell: {row}", f"- Shell: {row}\n{again}", 1))
    for loose in ("- shell:", "* Shell:", "  - Shell:", "- Shell :", "-Shell:"):
        assert guess.validate(filled("x").replace("- Shell:", loose)) == guess.validate(filled("x"))


@pytest.mark.parametrize("stop", [OSError(28, "No space left on device"), KeyboardInterrupt()])
def test_a_write_that_fails_leaves_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stop: BaseException
) -> None:
    sheet = tmp_path / "sheet.md"
    sheet.write_text(filled("o"))

    def fail(*_: object, **__: object) -> None:
        raise stop

    with monkeypatch.context() as patch:
        patch.setattr(files.os, "fsync", fail)
        for args in (["check", str(sheet)], ["init", "--out", str(tmp_path / "new.md")]):
            if isinstance(stop, OSError):
                assert main(["guess", *args]) == 1
            else:
                with pytest.raises(KeyboardInterrupt):
                    main(["guess", *args])
            assert [p.name for p in tmp_path.iterdir()] == ["sheet.md"]
    assert main(["guess", "check", str(sheet)]) == 0


def test_verify_says_what_is_wrong(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sheet = tmp_path / "sheet.md"
    sheet.write_text(filled("o"))
    assert main(["guess", "check", str(sheet)]) == 0
    record = guess.record_path(sheet)
    loop = tmp_path / "loop.md"
    loop.symlink_to(loop)
    for place, content, why in ((record, "{", "cannot be read"), (record, "{}", "not a record"), (sheet, None, "not there")):
        place.unlink() if content is None else place.write_text(content)
        assert main(["guess", "verify", str(sheet)]) == 1
        assert why in capsys.readouterr().err
    for action in ("check", "verify"):
        assert main(["guess", action, str(loop)]) == 1
    assert str(tmp_path) not in capsys.readouterr().err
