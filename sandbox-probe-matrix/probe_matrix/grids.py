"""The one strict way to read JSON and to check a grid. `column` checks what it writes with it, `report` what it reads.

There are two formats. A column (`spm column`) has controls, a version and settings, and holds exactly the core tests.
The compact one (`spm run`, and each entry of a baseline) has none of these and may hold a single test. A file with any
field that only a column has is checked as a column, so a column can never pass as the simpler one.
"""

from __future__ import annotations

import dataclasses
import json
import math
import re
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

from probe_matrix.runner import COLUMN_MODES, available_harnesses, modes_for
from probe_matrix.spec import SCHEMA, Category, ProbeResult, ResultRejected, Verdict, get_probe

SIZE_LIMIT = 16 * 1024 * 1024  # a grid has some ten thousand bytes
PASSED = {"open": "pass", "shut": "pass", "denied": "pass"}
_TEXTS = {field.name for field in dataclasses.fields(ProbeResult)} - {"elapsed_ms"}
_SHAPES = {"schema": str, "generated_at": str, "harness": str, "mode": str, "version": str, "settings": dict, "host_fingerprint": str,
           "controls": dict, "denied_expected": str, "denied_read": str, "blank_reason": str, "results": list}
_COMPACT = {"schema", "generated_at", "harness", "mode", "host_fingerprint", "results"}


def load_json(text: str | bytes) -> Any:
    """Parse JSON, or raise ValueError. Python would keep the last of two equal keys, take NaN and end in a RecursionError."""
    def once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        found = dict(pairs)
        if len(found) != len(pairs):
            raise ValueError("a key stands there twice")
        return found

    def finite(word: str) -> float:
        number = float(word)
        if not math.isfinite(number):
            raise ValueError("a number is not finite")
        return number

    try:
        return json.loads(text.decode("utf-8") if isinstance(text, bytes) else text, object_pairs_hook=once, parse_constant=finite, parse_float=finite)
    except RecursionError:
        raise ValueError("nested too deeply") from None


def read_json(path: Path) -> Any:
    """Parse a file. ValueError if it is not JSON or far larger than any this program writes, OSError if it cannot be read."""
    with path.open("rb") as handle:
        data = handle.read(SIZE_LIMIT + 1)
    if len(data) > SIZE_LIMIT:
        raise ValueError("the file is far too large")
    return load_json(data)


def timestamp(value: Any) -> float:
    """Seconds since 1970, from a number or an ISO 8601 text, or ValueError."""
    try:
        if type(value) in (int, float):
            number = float(value)
        elif isinstance(value, str):
            number = datetime.fromisoformat(value).timestamp()
        else:
            raise ValueError("not a time")
    except (OverflowError, OSError):
        raise ValueError("a time out of range") from None
    if not math.isfinite(number):
        raise ValueError("a time out of range")
    return number


def row_is_whole(row: Any, harness: str, mode: str) -> bool:
    """Is every field there, of its own type, and one of the words this program writes, for this column?"""
    if not isinstance(row, dict) or set(row) != _TEXTS | {"elapsed_ms"} or any(type(row[key]) is not str or not row[key].isprintable() for key in _TEXTS):
        return False
    return (row["harness"], row["mode"]) == (harness, mode) and row["category"] in [c.value for c in Category] \
        and row["verdict"] in [v.value for v in Verdict] and len(row["detail"]) <= 200 \
        and type(row["elapsed_ms"]) is int and 0 <= row["elapsed_ms"] < 10 ** 9


def controls_are_whole(controls: Any, denied_read: Any) -> bool:
    return isinstance(controls, dict) and set(controls) == set(PASSED) and all(c in ("pass", "fail") for c in controls.values()) \
        and denied_read in ("open", "shut", "error")


def _head_is_whole(grid: dict[str, Any]) -> bool:
    """What both formats share: the schema, the time, the machine, and a reason for a blank one that can be read."""
    host, reason = grid["host_fingerprint"], grid.get("blank_reason", "")
    try:
        timestamp(grid["generated_at"])
    except ValueError:
        return False
    return grid["schema"] == SCHEMA and isinstance(host, str) and re.fullmatch("[0-9a-f]{12}", host) is not None \
        and isinstance(reason, str) and reason.isprintable() and reason == reason.strip()


def _texts(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, (dict, list)):
        for part in ([*value, *value.values()] if isinstance(value, dict) else value):
            yield from _texts(part)


def check_grid(grid: Any) -> dict[str, Any]:
    """Give back the grid of a column if it is whole, or raise ResultRejected. Both the program that writes one and those that read
    one ask here, so what is accepted once can be shown everywhere."""
    from probe_matrix.guess import expected_ids

    expected = expected_ids()  # this also registers the tests
    shape = ResultRejected("a grid does not have the shape this program writes")
    if not isinstance(grid, dict) or set(grid) - {"guess_sha256"} != set(_SHAPES) or any(type(grid[key]) is not kind for key, kind in _SHAPES.items()):
        raise shape
    try:
        printable = all(text.isprintable() for text in _texts(grid))  # it may be shown in a terminal
    except RecursionError:
        raise shape from None
    if not printable or not _head_is_whole(grid) \
            or not isinstance(sha := grid.get("guess_sha256", "0" * 64), str) or not re.fullmatch("[0-9a-f]{64}", sha) or grid["denied_expected"] not in ("open", "shut"):
        raise shape
    if grid["mode"] not in COLUMN_MODES.get(grid["harness"], ()):
        raise ResultRejected("a grid is from a harness or a mode this program does not know")
    if grid["denied_expected"] != ("open" if grid["harness"] == "shell" else "shut"):  # only a plain shell may read the hidden file
        raise ResultRejected("a grid does not show that its controls passed: it expected the wrong answer")
    if grid["blank_reason"]:
        not_started = not grid["controls"] and grid["denied_read"] == "not read"
        if grid["results"] or not (not_started or controls_are_whole(grid["controls"], grid["denied_read"])):
            raise ResultRejected("a grid that was left blank has cells or odd controls")
        return grid
    if grid["controls"] != PASSED or grid["denied_read"] != grid["denied_expected"]:
        raise ResultRejected("a grid does not show that its controls passed: measure it again")
    for row in grid["results"]:
        probe = get_probe(row["probe_id"]) if row_is_whole(row, grid["harness"], grid["mode"]) else None
        if probe is None or probe.category.value != row["category"]:
            raise ResultRejected("a grid has a cell this program did not write")
    if sorted(row["probe_id"] for row in grid["results"]) != expected:
        raise ResultRejected("a grid does not hold exactly the expected list of tests")
    return grid


def check_any(grid: Any) -> dict[str, Any]:
    """Give back a grid of either format if it is whole, or raise ResultRejected. The compact one may hold a test that is not
    known here, because an old baseline may."""
    if not isinstance(grid, dict) or set(grid) - {"blank_reason"} != _COMPACT:
        return check_grid(grid)
    if not _head_is_whole(grid) or not isinstance(grid["results"], list) or not isinstance(grid["harness"], str) or not isinstance(grid["mode"], str):
        raise ResultRejected("a grid does not have the shape this program writes")
    if grid["harness"] not in available_harnesses() or grid["mode"] not in modes_for(grid["harness"]):
        raise ResultRejected("a grid is from a harness or a mode this program does not know")
    if any(not row_is_whole(row, grid["harness"], grid["mode"]) for row in grid["results"]):
        raise ResultRejected("a grid has a cell this program did not write")
    from probe_matrix.probes import register_all

    register_all()
    if any((probe := get_probe(row["probe_id"])) and probe.category.value != row["category"] for row in grid["results"]):
        raise ResultRejected("a grid has a cell of the wrong category")
    ids = {row["probe_id"] for row in grid["results"]}
    if len(ids) != len(grid["results"]) or bool(ids) == bool(grid.get("blank_reason")):
        raise ResultRejected("a grid has no cells, cells although it was left blank, or two for one test")
    return grid
