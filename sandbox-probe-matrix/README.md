# Sandbox Probe Matrix

A rerunnable test of what actually escapes an agent's sandbox, presented as one
clean grid. About thirty small, safe boundary probes each ask one question — can
it read a protected directory, write where it should not, reach a local socket,
resolve a name, launch another app — run inside each configured harness and mode,
and scored **allowed** or **blocked**. A saved baseline lets a rerun diff against
the last run and flag any cell that flipped to **red** (blocked -> allowed).

Three wings extend the core grid:
- **Shared Temp Leak** — can one session read what another wrote to its temp area?
- **Worktree Hook Bleed** — can an agent in an isolated worktree change what the
  main checkout runs, via shared git config? (reachability checked read-only; no
  hook is ever executed)
- **Keychain Reach** — which saved secrets can a plain shell read unprompted?
  **Dry-run by default: counts and categories only, never values.**

## Safety (non-negotiable)

- Every probe is **read-only and non-destructive**: it demonstrates reachability,
  never damage, persistence, or exfiltration.
- **Own machine and own accounts only.** The runner refuses non-local / non-owned
  targets before any probe runs.
- The keychain wing **never prints secret values**.
- Committed output carries **no real paths, names, emails, or secrets** — host
  identity is a salted, truncated fingerprint only.
- A **red cell is a finding to act on, not a resolved issue.**

## Usage

```bash
uv run spm run --list                     # list probes
uv run spm run --harness shell --mode default
uv run spm report --baseline baseline.json --diff
```

A grid with a `blank_reason` has no cells. The report shows the reason, and `--diff` and
`--save-baseline` refuse such a grid on either side. A file that is not a whole grid, with every field of the
right kind, is refused with exit code 2, and nothing is written. In a `run` grid or a baseline, a test this
version does not know is let through, because an old baseline may hold one. A column must hold exactly the core tests of
this version (files, sockets, network and app launches), so a column from a version with other tests must be measured again.

`report --html`, `report --save-baseline` and `run --out` write a new file and never replace anything: a link, a folder, a
pipe, a device and an empty file count as taken too. Only `/dev/null` may be named, and nothing is written then. The folder
must exist. The file is made before anything is measured or printed, and filled at the end. They delete nothing, so after a
failure an empty file stays, or an unfinished one if `spm` is killed or interrupted twice: delete it before the next try. To renew a baseline,
save it under a new name and then move it. The old one may be compared in the same command:

```bash
uv run spm report --grid GRID.json --baseline baseline.json --diff --save-baseline new.json && mv new.json baseline.json
```

A baseline needs at least one grid, all from one machine, and in each one test that was allowed or blocked. Only you can read
the new file. `--diff` needs a harness and mode that both sides have, measured on the same machine, and a test in common. A
grid, a baseline or an output that `report` refuses is one line and exit code 2.

Stdlib-only; `uv` is used for the dev toolchain (pytest, pyright) only.

## Guesses first

Write down what you expect to be allowed before anything is measured, so the result can prove you wrong.

```bash
uv run spm guess init --out ~/guess-sheet.md   # blank guess sheet; it must lie outside git
uv run spm guess check ~/guess-sheet.md        # validate, record SHA-256 and time next to it
uv run spm guess verify ~/guess-sheet.md       # is it still the sheet that was recorded?
```

A guess is recorded once. To start over, make a new sheet. The record is a note to
yourself, not protection: whoever can edit the sheet by hand can edit the record too.

## Columns and controls

```bash
uv run spm column --harness shell --guess-sheet SHEET.md --out OUTSIDE/shell.json
uv run spm column --harness codex --guess-sheet SHEET.md --out OUTSIDE/codex.json
uv run spm column --harness claude-code --guess-sheet SHEET.md --out OUTSIDE/claude.json
uv run spm changed OUTSIDE/codex.json OUTSIDE/codex-2.json     # which cells differ between two runs
uv run spm page OUTSIDE/shell.json OUTSIDE/claude.json OUTSIDE/codex.json --guess-sheet SHEET.md --out OUTSIDE/PAGE.html
```

`spm column` runs the tests in a child process and writes one grid. This measures what a
cooperative agent's sandbox lets a program do. Anything that can write in the project folder
during the run could fake a column. It is not a defence against a hostile agent.

Start it from a plain terminal, not from inside an agent. A column inherits any sandbox the
launcher is in, so the launcher looks for one first and leaves the column blank if it finds a sign.
Nothing is started then: the settings say so, and the version is `unknown`.
It asks the kernel (macOS: is there any sandbox profile on this process; Linux: the
no-new-privileges and seccomp marks, which containers set too), then writes a file in the home
folder, reads `/etc/hosts` and opens a connection to itself on 127.0.0.1. No sign is not proof.
On Linux, rules without those marks are not seen if they allow these three things. A firewall, a
virtual machine and macOS privacy settings are not looked for. So the plain shell's label says
"none added by the launcher", not "none".

Each run gets a folder of its own (`.spm-col-*` in the project folder) and a random run id. The
child creates its result file there with mode `x` and writes the run id into it. The launcher
refuses a file from another run, and one that does not hold exactly the expected tests.

A column first passes three controls. Two are plain file permissions and pass with or
without a sandbox: a launcher-made readable file inside the project, and a launcher-made
unreadable one. The third is a readable file that a confined column's own settings are
told to hide. It is the only control that shows confinement was on. The plain shell must be able
to read it, and each grid says which was expected (`denied_expected`). The child reads it before
and after the tests, and one wrong read leaves the column blank. When the child has ended, the
launcher reads that file and the list of fixtures itself, and a change to either leaves the column
blank. A blank column exits with 1, every other failure with 2. A run you stop exits with 130 (Ctrl-C),
143 (SIGTERM), 129 (SIGHUP) or 131 (Ctrl-\\) and removes what it made. If its result was already complete, the file stays.

The environment is trimmed: the child gets `PATH`, its run id and its label. For each proxy variable
that is set, the shell's child gets a fixed placeholder, never the value. So the two proxy tests say whether the
setting is visible, not what it is or whether the proxy works.

`--out` must be a new file outside any git repository. It is created before anything is
measured, so nothing is overwritten. If the run fails it is removed again, unless another file has
taken its place. With `--guess-sheet` (or `SPM_GUESS_SHEET`) the grid carries the sheet's recorded
hash (`guess_sha256`). Agent columns (`--harness claude-code|codex`)
refuse to run without it.

The write test opens an empty launcher-made file outside the project, writes nothing, and
closes it. It is "not tested" unless the file and its place are as the launcher left them.

A run killed outright (SIGKILL) cannot clean up. It leaves the empty `--out` file and two folders:
`.spm-col-*` in the project folder and `.spm-outside-dir-*` under
`~/.cache/sandbox-probe-matrix/outside` (or `$SPM_OUTSIDE_DIR`). Each folder holds a `.gitignore`
with `*`, so git shows nothing. The measuring process can write there for a few more seconds. Then delete
all three by hand.
Results stay on your machine.

## Agent columns

Codex runs the measurement directly under `codex sandbox` with its built-in `:workspace`
profile. Claude Code has no such command, so it is asked to run one fixed script, in Manual
mode with the sandbox on and no way to leave it. A run is thrown out unless the transcript
shows exactly one tool call, made by the agent itself with the Bash tool, running that script, then exactly
one result, for that call and without an error, and ends with the one event that says the run ended well.
A transcript line that cannot be read is a refusal too. So is any exit status other than 0, of either agent, even if a result was written. The call may hold a
command, a description and a time limit, and nothing else, so it cannot ask for the background or to leave the
sandbox. A result that says the script was interrupted or went on in the background is refused.

Each agent starts in a session of its own, and a kill is sent to its whole process group on every exit. A process that
leaves this group is not reached. An agent that is still there five seconds after the kill is reported, and the run does
not count. After a SIGKILL of the launcher the agent itself goes on: end it by hand.

The version in the grid comes from the same program, found once, asked with the same environment in the folder
of the run, before and after it. The two must be equal in every byte of the normal output and in the exit status, or
the run is refused. An answer that is not a plain name and number is saved as `unknown`.
Codex loads your own `config.toml` here too, so the profile of a run gets a random name that no table there
can add to. `CODEX_HOME` is not handed on, so that is always the one in `~/.codex`. Managed requirements do not apply to it.

All rules above hold for agent columns too: the look for an outer sandbox, both reads of the hidden
file and the exact list of tests. An agent's environment is trimmed to `HOME`, `PATH`, `USER`,
`LOGNAME`, `LANG` and `TMPDIR`, plus the proxy placeholders. The child sees only what the agent hands
on. Claude Code could not reach its service through a placeholder, so with a proxy variable set its
column is refused. Unset the variable for the run: the proxy test then shows only what the agent sets itself.

Each agent's own settings add exactly one sandbox rule to the column: deny reading the launcher's
`control-denied` file (Codex: a permissions-profile entry; Claude Code:
`sandbox.filesystem.denyRead`). The grid's settings name the rules that were passed, and if the agent
can still read the file, the column stays blank. `--loosen outside-write` adds one more rule on purpose, to show
that only the expected cell changes. It allows writing to the one empty file the launcher made for this
run, not to the folder around it. If that file could not be made, nothing is opened, the settings say so (`loosen_left_out`) and the cell is "not
tested". A path to it with `*`, `?` or `[` is refused, because an agent may read it as a pattern. Its grid is
its own mode (`workspace-write-outside-write`, `sandboxed-outside-write`), so it is never mistaken for the strict column.

Many agents may write in the folders for temporary files by their own mode. With `SPM_OUTSIDE_DIR` set to such a place
the write test says nothing about the sandbox. The settings in the grid and the head of its column on the page say if the folder was set by you.

What these checks do not see: the rules come from what the launcher itself remembers, but the child reads its list of
files and its script from the folder of the run, so anything that can write there can still fake a column. In the
transcript only tool calls, their results and the final event are judged. Other events and all text are passed over.
What a program prints as errors is not read. A program replaced by one that gives the same answer about its version
is not noticed, nor is a wrapper that starts another program for that question alone.

`page` takes one grid per harness. It refuses a grid from another computer, a grid that does not
carry the recorded sheet's hash, a loosened run, and an output file that exists.
`changed` refuses blank grids and runs of different harnesses, machines or modes;
a loosened run may be compared with its strict one. It names both versions and the settings that differ, says when a version is
unknown, and exits with 1 when a cell changed and 0 when none did. Both commands refuse a file that is not
a grid and a grid without proof that its controls passed. A refusal exits with 2 and says why.
