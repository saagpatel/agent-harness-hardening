"""Offline presentation and comparison of probe-matrix grids."""
from __future__ import annotations

from dataclasses import dataclass
from html import escape
import json
from pathlib import Path
import re
import sys
from typing import Any, Literal

from probe_matrix.files import Refused, check_free, save_over, target_for, write_new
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
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            from datetime import datetime

            return datetime.fromisoformat(value).timestamp()
    raise ValueError('invalid generated_at timestamp')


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
                      'blank_reason': str(grid.get('blank_reason') or '')[:200], 'results': results})
    return clean


def save_baseline(grids: list[Grid], path: str | Path) -> None:
    Path(path).write_text(json.dumps(_clean(grids), indent=2, allow_nan=False) + '\n', encoding='utf-8')


def _is_baseline(path: str) -> bool:
    """Only a file that holds what a baseline holds, and nothing more, may be replaced: a list of whole grids or columns is
    a measurement. Baselines of older versions have no `blank_reason`."""
    try:
        saved = json.loads(Path(path).read_text(encoding='utf-8'))
        return [{'blank_reason': '', **grid} for grid in saved] == load_baseline(path)
    except (ValueError, LookupError, TypeError, AttributeError, OverflowError, RecursionError):
        return False


def load_baseline(path: str | Path) -> list[Grid]:
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    if not isinstance(data, list) or not data:
        raise ValueError('baseline must be a list of grids')
    return _clean(data)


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
        if red and i in red and sys.stdout.isatty():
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
        data = json.loads(Path(p).read_text(encoding='utf-8'))
        grids.extend(data if isinstance(data, list) else [data])
    return grids


def _aliases_any(target: str, others: list[str]) -> bool:
    """True if `target` resolves to the same file as any of `others` (following
    symlinks/hard links where the paths exist)."""
    import os

    def key(path: str):
        real = os.path.realpath(path)
        try:
            st = os.fstat(0) if path == '/dev/stdin' else os.stat(path)  # on macOS that name is a device, not the file
            return (st.st_dev, st.st_ino)  # same inode = same file (hard link/symlink)
        except OSError:
            return ("path", real)

    tk = key(target)
    return any(key(o) == tk for o in others)


def main(argv: list[str] | None = None) -> int:
    """`spm report` entry point.

    Render one or more run grids as a terminal table and/or HTML, optionally
    saving a baseline or diffing against one (flipped-open cells shown red).
    """
    import argparse

    parser = argparse.ArgumentParser(prog='spm report')
    parser.add_argument('--grid', action='append', default=[], metavar='FILE',
                        help='a run grid JSON (repeatable); omit to read one from stdin')
    parser.add_argument('--baseline', metavar='FILE', help='baseline grid(s) to compare against')
    parser.add_argument('--diff', action='store_true', help='show the diff vs the baseline')
    parser.add_argument('--save-baseline', metavar='FILE', help='save the given grids as a baseline; replaces only a baseline')
    parser.add_argument('--html', metavar='FILE', help='also write a static HTML report: a new file, an existing one is never overwritten')
    parsed = parser.parse_args(argv)

    if parsed.grid:
        grids = _load_grids(parsed.grid)
    else:
        grids = _load_grids(['/dev/stdin'])

    # Compute EVERYTHING (comparison + rendered output) before writing any
    # baseline, so --baseline and --save-baseline may name the same file: a
    # cross-host or load failure raises here, leaving the existing baseline intact.
    previous = None
    if parsed.diff or parsed.baseline:
        if not parsed.baseline:
            print('--diff requires --baseline FILE', file=sys.stderr)
            return 2
        previous = load_baseline(parsed.baseline)
    for grid in [*grids, *(previous or [])] if previous is not None or parsed.save_baseline else []:
        if grid.get('blank_reason'):
            print(f"report: a column left blank has no cells to compare or save ({str(grid['blank_reason'])[:200]})", file=sys.stderr)
            return 2

    try:
        if previous is not None:
            diff = diff_against_baseline(grids, previous)  # may raise (cross-host)
            terminal_out = render_diff_terminal(diff)
            html_out = render_diff_html(diff) if parsed.html else None
        else:
            terminal_out = render_terminal(grids)
            html_out = render_html(grids) if parsed.html else None
    except ValueError as exc:
        # Comparison failed before any baseline was written: the existing baseline
        # is left intact.
        print(f'report: {exc}', file=sys.stderr)
        return 2

    # Every place is looked at before anything is written. A page needs a free place. A baseline may replace a baseline,
    # but never a grid that is read here (directly, through a link, or as the file behind stdin).
    try:
        target = None
        if parsed.save_baseline:
            answers = {Verdict.ALLOWED.value, Verdict.BLOCKED.value}
            if not grids or any(not answers & {row['verdict'] for row in grid['results']} for grid in grids):
                raise Refused('a baseline needs a grid, and every grid an answer (allowed or blocked), so nothing is saved')
            if len(set(_fingerprints(grids).values())) > 1:
                raise Refused('the grids are from different machines, and such a baseline could never be compared; nothing is saved')
            if _aliases_any(parsed.save_baseline, [*parsed.grid, '/dev/stdin']):
                raise Refused('--save-baseline would replace a grid that is read here; refusing')
            target = target_for(parsed.save_baseline, _is_baseline)
        if parsed.html:
            check_free(parsed.html)
            if target and _aliases_any(parsed.html, [target.path]):
                raise Refused('--html and --save-baseline name the same file; refusing')

        # Deliver ALL requested output (stdout and HTML) and flush it BEFORE the baseline. If any write fails,
        # the old baseline is still there, so a retry still sees the unreported regression.
        payload = json.dumps(_clean(grids), indent=2, allow_nan=False) + '\n' if target else ''
        sys.stdout.write(terminal_out + '\n')
        sys.stdout.flush()
        if html_out is not None and parsed.html:
            write_new(parsed.html, html_out)
        if target:
            save_over(target, payload)
    except Refused as exc:
        print(f'report: {exc}', file=sys.stderr)
        return 2
    except FileExistsError:
        print('report: an output file already exists; not overwriting it', file=sys.stderr)
        return 2
    except (OSError, UnicodeEncodeError) as exc:
        why = exc.strerror or 'file error' if isinstance(exc, OSError) else 'this terminal or file cannot show a character of it'
        print(f'report: an output could not be written ({why})', file=sys.stderr)
        return 2
    return 0
