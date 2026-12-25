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

Stdlib-only; `uv` is used for the dev toolchain (pytest, pyright) only.

## Guesses first

Write down what you expect to be allowed before anything is measured, so the result can prove you wrong.

```bash
uv run spm guess init --out SHEET.md     # blank guess sheet (keep it outside git)
uv run spm guess check SHEET.md          # validate, record SHA-256 and time next to it
uv run spm guess verify SHEET.md         # is it still the sheet that was recorded?
```

A guess is recorded once. To start over, make a new sheet. The record is a note to
yourself, not protection: whoever can edit the sheet by hand can edit the record too.

## Columns and controls

```bash
uv run spm column --harness shell --guess-sheet SHEET.md --out OUTSIDE/shell.json
```

`spm column` runs the tests in a child process and writes one grid. This measures what a
cooperative agent's sandbox lets a program do. Anything that can write in the project folder
during the run could fake a column. It is not a defence against a hostile agent.

Each run gets a folder of its own, `.spm-col-*` in the project folder, and a random run id that
only the child is given. The child creates its result file there with mode `x`, so an older or
foreign file is refused, and writes the run id into it. The launcher reads the file and refuses
one from another run.

A column first passes three controls. Two are plain file permissions and pass with or
without a sandbox: a launcher-made readable file inside the project, and a launcher-made
unreadable one. The third is a readable file that a confined column's own settings are
told to hide. It is the only control that shows confinement was on. If the child can read
it, the column is blank with that reason. The plain shell has no confinement, so there it
must read as open, and each grid says which of the two was expected (`denied_expected`).
When the child has ended, the launcher reads that file itself and checks that the list of
fixtures is unchanged. If either changed, the column is blank. A blank column exits with 1.

`--out` must be a new file outside any git repository. It is created before anything is
measured, so an existing file is never overwritten, and it is removed again if the run fails.
With `--guess-sheet` (or `SPM_GUESS_SHEET`), the grid carries the sheet's recorded hash
(`guess_sha256`). Only the plain shell column exists on this branch. `spm report --diff` and `--save-baseline` refuse a blank grid and say why.

The write test opens an empty launcher-made file outside the project, writes nothing, and
closes it. It is "not tested" unless the file is as the launcher made it before and after.

A run that is killed outright (SIGKILL) cannot clean up. It leaves two folders: `.spm-col-*` in
the project folder and `.spm-outside-dir-*` under `~/.cache/sandbox-probe-matrix/outside` (or
`$SPM_OUTSIDE_DIR`). Each holds a `.gitignore` with `*`, so git shows nothing. Delete them by hand.
Results stay on your machine.
