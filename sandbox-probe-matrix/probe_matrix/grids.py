"""The one strict way to read JSON and to check a grid. Every command that reads or writes a grid uses it."""

from __future__ import annotations

import dataclasses
import json
import re
from collections.abc import Iterator
from datetime import datetime
from typing import Any

from probe_matrix.runner import available_harnesses, modes_for
from probe_matrix.spec import SCHEMA, Category, ProbeResult, ResultRejected, Verdict, get_probe

PASSED = {"open": "pass", "shut": "pass", "denied": "pass"}
_TEXTS = {field.name for field in dataclasses.fields(ProbeResult)} - {"elapsed_ms"}
_SHAPES = {"schema": str, "generated_at": str, "harness": str, "mode": str, "version": str, "settings": dict, "host_fingerprint": str,
           "controls": dict, "denied_expected": str, "denied_read": str, "blank_reason": str, "results": list}


def load_json(text: str | bytes) -> Any:
    """Parse JSON, or raise ValueError. Python would keep the last of two equal keys, take NaN and end in a RecursionError."""
    def once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        found = dict(pairs)
        if len(found) != len(pairs):
            raise ValueError("a key stands there twice")
        return found

    def refuse(word: str) -> None:
        raise ValueError(f"{word} is not JSON")

    try:
        return json.loads(text.decode("utf-8") if isinstance(text, bytes) else text, object_pairs_hook=once, parse_constant=refuse)
    except RecursionError:
        raise ValueError("nested too deeply") from None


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


def _texts(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, (dict, list)):
        for part in ([*value, *value.values()] if isinstance(value, dict) else value):
            yield from _texts(part)


def check_grid(grid: Any) -> dict[str, Any]:
    """Give back the grid of a column if it is whole, or raise ResultRejected. Both the program that writes one and those that read
    one ask here, so what is accepted once can be shown everywhere."""
    from probe_matrix.probes import register_all

    register_all()
    shape = ResultRejected("a grid does not have the shape this program writes")
    if not isinstance(grid, dict) or set(grid) - {"guess_sha256"} != set(_SHAPES) or any(type(grid[key]) is not kind for key, kind in _SHAPES.items()):
        raise shape
    try:
        datetime.fromisoformat(grid["generated_at"])
        printable = all(text.isprintable() for text in _texts(grid))  # it may be shown in a terminal
    except (ValueError, RecursionError):
        raise shape from None
    if not printable or grid["schema"] != SCHEMA or not re.fullmatch("[0-9a-f]{12}", grid["host_fingerprint"]) \
            or not re.fullmatch("[0-9a-f]{64}", str(grid.get("guess_sha256", "0" * 64))) or grid["denied_expected"] not in ("open", "shut"):
        raise shape
    if grid["harness"] not in available_harnesses() or grid["mode"] not in modes_for(grid["harness"]):
        raise ResultRejected("a grid is from a harness or a mode this program does not know")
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
    if not grid["results"] or len({row["probe_id"] for row in grid["results"]}) != len(grid["results"]):
        raise ResultRejected("a grid has no cells, or two for one test")
    return grid
