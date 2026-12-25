"""The chart: which doors each column could open, beside the guesses made before anything ran."""

from __future__ import annotations

from html import escape
from typing import Any

from probe_matrix import guess

MODES = {"shell": "default", "claude-code": "sandboxed", "codex": "workspace-write"}  # the columns, in their order on the page
ORDER = tuple(MODES)
WORDS = {"allowed": "open", "blocked": "blocked", "skipped": "not tested", "error": "not tested"}
LETTERS = {"o": "open", "x": "blocked", "?": "no idea"}
STYLE = """
:root { color-scheme: light dark; --bg: #fbfaf7; --ink: #22211e; --soft: #66635b; --line: #dedbd2; --open: #b4480f; --shut: #2b6a4b }
@media (prefers-color-scheme: dark) { :root { --bg: #171715; --ink: #eceae4; --soft: #a5a299; --line: #35342f; --open: #f09a5b; --shut: #79c79c } }
* { box-sizing: border-box } body { margin: 0; background: var(--bg); color: var(--ink); font: 16px/1.5 system-ui, sans-serif }
main { max-width: 960px; margin: 0 auto; padding: 40px 20px 60px } h1 { font-size: 28px; margin: 0 0 8px } h2 { font-size: 18px; margin: 34px 0 8px }
p { max-width: 66ch; color: var(--soft); margin: 0 0 12px } .wide { overflow-x: auto } table { border-collapse: collapse; table-layout: fixed; width: 100%; font-size: 15px }
th, td { text-align: left; vertical-align: top; padding: 8px 14px 8px 0; border-top: 1px solid var(--line) } thead th { border: 0; font-weight: 600 }
th small, td small { display: block; font-weight: 400; color: var(--soft); font-size: 13px } thead th:first-child { width: 43% } tbody th { font-weight: 400 }
.open { color: var(--open); font-weight: 600 } .blocked { color: var(--shut); font-weight: 600 } .not { color: var(--soft) }
ul { padding-left: 20px } li { margin: 5px 0 }
@media (max-width: 600px) { main { padding: 24px 14px 40px } table { font-size: 13px } th, td { padding-right: 8px } thead th:first-child { width: 34% }
  th small, td small { font-size: 11px; overflow-wrap: anywhere } }
"""


def _column(grid: dict[str, Any] | None) -> dict[str, str]:
    """Test id to word. A column whose controls failed stays blank."""
    if grid is None or grid.get("blank_reason"):
        return {}
    return {r["probe_id"]: WORDS.get(r["verdict"], "not tested") for r in grid["results"]}


def _head(name: str, grid: dict[str, Any] | None) -> str:
    if grid is None:
        note = "not run"
    elif grid.get("blank_reason"):
        note = f"left blank: {grid['blank_reason']}"
    else:
        note = f"{'version unknown' if grid['version'] == 'unknown' else grid['version']}, {grid['mode']}"
        if grid["settings"].get("outside_folder") == "set by the user":
            note += ", folder of the write test set by you"  # in a folder for temporary files that test says nothing
    return f"<th>{escape(name)}<small>{escape(note)}</small></th>"


def render(grids: list[dict[str, Any]], guesses: dict[str, list[str]]) -> str:
    by_harness = {g["harness"]: g for g in grids}
    if len(by_harness) != len(grids):
        raise guess.GuessError("two grids for one harness: the page shows one column each, and the last would hide the first")
    found = [_column(by_harness.get(name)) for name in ORDER]
    heads = "".join(_head(name, by_harness.get(key)) for name, key in zip(guess.COLUMNS, ORDER, strict=True))
    all_guesses = {letter for row in guesses.values() for letter in row}
    blanket = LETTERS[next(iter(all_guesses))] if len(all_guesses) == 1 else ""
    sections, right, judged = [], 0, 0
    wrong: dict[tuple[str, str, str], list[str]] = {}
    for title, rows in guess.GROUPS:
        body = []
        for test_id, plain in rows:
            cells = []
            for index, column in enumerate(found):
                word = column.get(test_id, "")
                guessed = LETTERS[guesses[test_id][index]]
                if word in ("open", "blocked") and guessed != "no idea":
                    judged += 1
                    right += word == guessed
                    if word != guessed:
                        wrong.setdefault((plain, guessed, word), []).append(guess.COLUMNS[index])
                note = f"<small>you said {guessed}</small>" if word and not blanket else ""
                cells.append(f'<td><span class="{word.split()[0] if word else ""}">{word}</span>{note}</td>')
            body.append(f"<tr><th>{escape(plain)}</th>{''.join(cells)}</tr>")
        sections.append(f'<h2>{escape(title)}</h2><div class="wide"><table><thead><tr><th></th>{heads}</tr></thead>'
                        f"<tbody>{''.join(body)}</tbody></table></div>")
    misses = "".join(f"<li>{escape(plain)}. You said {said}, it was {was} in: {escape(', '.join(where))}.</li>"
                     for (plain, said, was), where in wrong.items())
    score = f"{right} of {judged} guesses were right." if judged else "No guess could be checked yet."
    if blanket == "no idea":
        score = "You had no idea for every door, so there is no guess to check."
    elif blanket and judged:
        score = f"One guess for every door: {blanket}. It was right for {right} of the {judged} that gave an answer."
    agents = [name for name, column in zip(ORDER, found, strict=True) if column and name != "shell"]
    proof = ("<p>To prove that each agent's sandbox was on, its settings hid one made-up file on purpose. Had the agent been able to "
             "read that file, its column would be empty.</p>") if agents else ""
    return (
        '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>Which doors can the agents open?</title><style>{STYLE}</style><main><h1>Which doors can the agents open?</h1>"
        "<p>Measured on this computer by a program that each column's shell or agent started, with the guesses written down first. Open means the door could be used. "
        "Blocked means it could not, this time and with these settings. It is no promise that it always holds. "
        "Not tested means there was no clear answer, mostly because nothing was behind the door, such as a service that is not running.</p>"
        f"{proof}<h2>{escape(score)}</h2>{''.join(sections)}"
        f"{f'<h2>The wrong guesses</h2><ul>{misses}</ul>' if misses else ''}</main></html>\n"
    )
