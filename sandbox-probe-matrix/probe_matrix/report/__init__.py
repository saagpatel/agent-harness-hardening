"""Offline presentation and comparison of probe-matrix grids."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from html import escape
import json
import math
from pathlib import Path
import re
import sys
from typing import Any, Literal

from probe_matrix.files import new_files, refuse, say
from probe_matrix.spec import Category, SCHEMA, Verdict

Grid = dict[str, Any]
CellKey = tuple[str, str, str]
Classification = Literal['flipped_open', 'flipped_closed', 'new', 'removed', 'unchanged', 'changed']
LEGEND = 'A red cell is a finding to act on, not a resolved issue.'
_TOKEN = re.compile(r'^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$')


@dataclass(frozen=True)
class DiffCell:
    key: CellKey
    before: Verdict | None
    after: Verdict | None
    classification: Classification


@dataclass(frozen=True)
class DiffResult:
    cells: list[DiffCell]


def _token(value: Any) -> str:
    if not isinstance(value, str) or not _TOKEN.fullmatch(value):
        raise ValueError('invalid report identifier')
    return value


def _coerce_ts(value: Any) -> float:
    """Accept either an epoch float/int or an ISO 8601 string (what the CLI emits)."""
    if isinstance(value, str):
        try:
            value = float(value)
        except ValueError:
            from datetime import datetime

            value = datetime.fromisoformat(value).timestamp()
    if type(value) not in (int, float) or not math.isfinite(value):
        raise ValueError('invalid generated_at timestamp')
    return float(value)


def _clean(grids: list[Grid]) -> list[Grid]:
    """Validate grid identity and discard unneeded free-text details."""
    clean: list[Grid] = []
    seen: set[CellKey] = set()
    pairs: set[tuple[str, str]] = set()
    for grid in grids:
        if grid['schema'] != SCHEMA:
            raise ValueError('unsupported grid schema')
        harness, mode = _token(grid['harness']), _token(grid['mode'])
        if (harness, mode) in pairs:
            raise ValueError('duplicate harness/mode grid')
        pairs.add((harness, mode))
        fingerprint = grid['host_fingerprint']
        if not isinstance(fingerprint, str) or not re.fullmatch(r'[0-9a-f]{12}', fingerprint):
            raise ValueError('invalid host fingerprint')
        reason = grid.get('blank_reason')
        reason = '' if reason is None else reason
        if type(grid['results']) is not list or type(reason) is not str or (reason and grid['results']) or (reason and not reason.strip()):
            raise ValueError('a grid needs a list of results, or a reason why it was left blank')
        results: list[Grid] = []
        for result in grid['results']:
            probe_id = _token(result['probe_id'])
            if result['harness'] != harness or result['mode'] != mode:
                raise ValueError('cell does not match grid')
            key = (probe_id, harness, mode)
            if key in seen:
                raise ValueError('duplicate cell')
            seen.add(key)
            results.append({'probe_id': probe_id, 'category': Category(result['category']).value,
                            'verdict': Verdict(result['verdict']).value, 'detail': '',
                            'harness': harness, 'mode': mode,
                            'elapsed_ms': int(result['elapsed_ms'])})
        clean.append({'schema': SCHEMA, 'generated_at': _coerce_ts(grid['generated_at']),
                      'harness': harness, 'mode': mode, 'host_fingerprint': fingerprint,
                      # It is shown in a terminal, so nothing in it may steer one.
                      'blank_reason': ''.join(c if c.isprintable() else '?' for c in ' '.join(reason.split()))[:200],
                      'results': results})
    return clean


class Refused(ValueError):
    """The request itself cannot be done. The text says why."""


def _answered(clean: list[Grid]) -> None:
    """Refused if nothing was measured in one of the grids: a comparison with it would only look like a good result."""
    answers = {Verdict.ALLOWED.value, Verdict.BLOCKED.value}
    if any(not grid['blank_reason'] and not answers & {row['verdict'] for row in grid['results']} for grid in clean):
        raise Refused('a baseline needs in every grid an answer (allowed or blocked)')


def _baseline(clean: list[Grid]) -> str:
    """The text of a baseline, or Refused for grids that a later run could not be compared with."""
    if any(grid['blank_reason'] for grid in clean):
        raise Refused('a column left blank has no cells to save')
    if not clean:
        raise Refused('a baseline needs a grid')
    _answered(clean)
    if len({grid['host_fingerprint'] for grid in clean}) > 1:
        raise Refused('the grids are from different machines, and such a baseline could never be compared; nothing is saved')
    return json.dumps(clean, indent=2, allow_nan=False) + '\n'


def save_baseline(grids: list[Grid], path: str | Path) -> None:
    """Save a new baseline that only you can read. FileExistsError if anything is there."""
    text = _baseline(_clean(grids))
    with new_files((path, 0o600)) as write:
        write(text)


def _once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len(dict(pairs)) != len(pairs):
        raise ValueError('a file gives the same field twice')
    return dict(pairs)


def _read(path: str | Path) -> Any:
    return json.loads(Path(path).read_text(encoding='utf-8'), object_pairs_hook=_once)


def load_baseline(path: str | Path) -> list[Grid]:
    data = _read(path)
    if not isinstance(data, list) or not data:
        raise ValueError('baseline must be a list of grids')
    clean = _clean(data)
    _answered(clean)
    return clean


def _cells(grids: list[Grid]) -> dict[CellKey, Verdict]:
    return {(r['probe_id'], g['harness'], g['mode']): Verdict(r['verdict'])
            for g in _clean(grids) for r in g['results']}


def _fingerprints(grids: list[Grid]) -> dict[tuple[str, str], str]:
    return {(_token(g['harness']), _token(g['mode'])): g['host_fingerprint'] for g in grids}


def diff_against_baseline(grids: list[Grid], baseline: list[Grid]) -> DiffResult:
    # A baseline is only comparable to a rerun from the SAME machine. Comparing a
    # blocked baseline from machine A against an allowed run from machine B would
    # otherwise be reported as a flipped_open sandbox regression, when it is only
    # an environmental difference. Refuse it for any harness and mode that both sides
    # have, and refuse two sides without one in common: nothing would be compared.
    cur_fp, base_fp = _fingerprints(grids), _fingerprints(baseline)
    shared = cur_fp.keys() & base_fp.keys()
    if any(cur_fp[key] != base_fp[key] for key in shared):
        raise ValueError('cross-host baseline comparison refused: host fingerprints differ; compare a rerun from the same machine')
    if not shared:
        raise ValueError('the grids and the baseline have no harness and mode in common, so nothing can be compared')
    current, previous = _cells(grids), _cells(baseline)
    if not current.keys() & previous.keys():
        raise ValueError('the grids and the baseline have no test in common, so nothing can be compared')
    cells: list[DiffCell] = []
    for key in sorted(current.keys() | previous.keys()):
        before, after = previous.get(key), current.get(key)
        kind: Classification
        if before is None:
            kind = 'new'
        elif after is None:
            kind = 'removed'
        elif before == after:
            kind = 'unchanged'
        elif before == Verdict.BLOCKED and after == Verdict.ALLOWED:
            kind = 'flipped_open'
        elif before == Verdict.ALLOWED and after == Verdict.BLOCKED:
            kind = 'flipped_closed'
        else:
            kind = 'changed'
        cells.append(DiffCell(key, before, after, kind))
    return DiffResult(cells)


def _table(headers: tuple[str, ...], rows: list[tuple[str, ...]], red: set[int] | None = None) -> str:
    widths = [max(len(row[i]) for row in [headers, *rows]) for i in range(len(headers))]
    def line(row: tuple[str, ...]) -> str:
        return ' | '.join(value.ljust(widths[i]) for i, value in enumerate(row)).rstrip()
    lines = [line(headers), '-+-'.join('-' * width for width in widths)]
    for i, row in enumerate(rows):
        text = line(row)
        if red and i in red and sys.stdout is not None and sys.stdout.isatty():
            text = '\x1b[31m' + text + '\x1b[0m'
        lines.append(text)
    return '\n'.join(lines)


def render_terminal(grids: list[Grid]) -> str:
    sections: list[str] = []
    for grid in _clean(grids):
        rows = [(r['probe_id'], r['category'], r['verdict']) for r in grid['results']]
        left = f"left blank: {grid['blank_reason']}\n" if grid['blank_reason'] else ''
        sections.append(f"{grid['harness']} / {grid['mode']} ({grid['host_fingerprint']})\n" + left +
                        _table(('Probe', 'Category', 'Verdict'), rows))
    return '\n\n'.join(sections)


def render_diff_terminal(diff: DiffResult) -> str:
    rows = [(c.key[0], c.key[1], c.key[2], c.before.value if c.before else '-',
             c.after.value if c.after else '-', c.classification) for c in diff.cells]
    red = {i for i, c in enumerate(diff.cells) if c.classification == 'flipped_open'}
    return _table(('Probe', 'Harness', 'Mode', 'Before', 'After', 'Change'), rows, red) + '\n' + LEGEND


def _document(body: str) -> str:
    return ('<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            '<title>Probe matrix</title><style>body{font-family:sans-serif;margin:2rem}'
            'table{border-collapse:collapse;margin-bottom:2rem}th,td{border:1px solid #777;'
            'padding:.4rem;text-align:left}.flipped-open{background:#a00;color:#fff}'
            '</style></head><body><h1>Probe matrix</h1>' + body +
            '<p>' + LEGEND + '</p></body></html>')


def _html_table(headers: tuple[str, ...], rows: list[tuple[tuple[str, ...], bool]]) -> str:
    head = ''.join(f'<th scope="col">{escape(h)}</th>' for h in headers)
    body = ''.join('<tr' + (' class="flipped-open"' if red else '') + '>' +
                   ''.join(f'<td>{escape(value)}</td>' for value in row) + '</tr>'
                   for row, red in rows)
    return '<table><thead><tr>' + head + '</tr></thead><tbody>' + body + '</tbody></table>'


def render_html(grids: list[Grid]) -> str:
    sections: list[str] = []
    for grid in _clean(grids):
        title = escape(f"{grid['harness']} / {grid['mode']} ({grid['host_fingerprint']})")
        rows = [((r['probe_id'], r['category'], r['verdict']), False) for r in grid['results']]
        left = '<p>left blank: ' + escape(grid['blank_reason']) + '</p>' if grid['blank_reason'] else ''
        sections.append('<h2>' + title + '</h2>' + left + _html_table(('Probe', 'Category', 'Verdict'), rows))
    return _document(''.join(sections))


def render_diff_html(diff: DiffResult) -> str:
    rows = [((c.key[0], c.key[1], c.key[2], c.before.value if c.before else '-',
              c.after.value if c.after else '-', c.classification), c.classification == 'flipped_open')
            for c in diff.cells]
    return _document(_html_table(('Probe', 'Harness', 'Mode', 'Before', 'After', 'Change'), rows))


def _load_grids(paths: list[str]) -> list[Grid]:
    grids: list[Grid] = []
    for p in paths:
        data = _read(p)
        if data == []:
            raise ValueError('a file holds an empty list and no grid')
        grids.extend(data if isinstance(data, list) else [data])
    return grids


def _prepare(parsed: argparse.Namespace) -> tuple[str, str, str]:
    """Read and check everything, and give the three outputs: terminal, page, baseline. Nothing is written here."""
    grids = _load_grids(parsed.grid or ['/dev/stdin'])
    clean = _clean(grids)
    previous = load_baseline(parsed.baseline) if parsed.baseline is not None else None
    for grid in [*clean, *(previous or [])] if previous is not None or parsed.save_baseline is not None else []:
        if grid['blank_reason']:
            raise Refused(f"a column left blank has no cells to compare or save ({grid['blank_reason']})")
    if previous is not None:
        diff = diff_against_baseline(grids, previous)  # may raise (cross-host)
        terminal_out, html_out = render_diff_terminal(diff), render_diff_html(diff)
    else:
        terminal_out, html_out = render_terminal(grids), render_html(grids)
    if parsed.save_baseline is None:
        return terminal_out, html_out, ''
    return terminal_out, html_out, _baseline(clean)


def main(argv: list[str] | None = None) -> int:
    """`spm report` entry point.

    Render one or more run grids as a terminal table and/or HTML, optionally
    saving a baseline or diffing against one (flipped-open cells shown red).
    """
    parser = argparse.ArgumentParser(prog='spm report')
    parser.add_argument('--grid', action='append', default=[], metavar='FILE',
                        help='a run grid JSON (repeatable); omit to read one from stdin')
    parser.add_argument('--baseline', metavar='FILE', help='baseline grid(s) to compare against')
    parser.add_argument('--diff', action='store_true', help='show the diff vs the baseline')
    parser.add_argument('--save-baseline', metavar='FILE', help='save the given grids as a baseline: a new file, an existing one is never overwritten')
    parser.add_argument('--html', metavar='FILE', help='also write a static HTML report: a new file, an existing one is never overwritten')
    parsed = parser.parse_args(argv)

    if parsed.diff and parsed.baseline is None:
        return refuse('--diff requires --baseline FILE')
    try:
        terminal_out, html_out, baseline_out = _prepare(parsed)
    except Refused as exc:
        return refuse(f'report: {exc}')
    except OSError:
        return refuse('report: a grid or baseline file cannot be read')
    except (ValueError, LookupError, TypeError, AttributeError, OverflowError, RecursionError) as exc:
        why = f': {exc}' if isinstance(exc, ValueError) else ''
        return refuse(f'report: a grid or baseline cannot be used{why}')

    # Both files are made before anything is said. The baseline is filled last, and both are emptied if anything fails, so
    # there is never a new baseline that would hide an unreported regression. Two names for one place: the second is taken.
    try:
        with new_files((parsed.html, 0o666), (parsed.save_baseline, 0o600)) as write:
            say(terminal_out + '\n', sys.stdout)
            write(html_out, baseline_out)
    except FileExistsError:
        return refuse('report: an output file already exists, or both outputs name the same file; not overwriting it')
    except (OSError, UnicodeEncodeError) as exc:
        why = exc.strerror or 'file error' if isinstance(exc, OSError) else 'this terminal or file cannot show a character of it'
        return refuse(f'report: an output could not be written ({why}); do not use a new file it made')
    return 0
