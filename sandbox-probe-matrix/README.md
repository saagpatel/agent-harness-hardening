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

Write down what you expect each agent to be allowed to do before you measure it, so the result can prove you wrong.

```bash
uv run spm guess init --out SHEET.md     # blank guess sheet (keep it outside git)
uv run spm guess check SHEET.md          # validate, record SHA-256 and time next to it
uv run spm guess verify SHEET.md         # is it still the sheet that was recorded?
```

## Columns, controls and signed results

```bash
uv run spm column --harness shell --out OUTSIDE/shell.json   # launcher -> measuring child -> signed result
```

A column first passes three controls. Two are plain file permissions and pass with or
without a sandbox: a launcher-made readable file inside the project, and a launcher-made
unreadable one. The third is a readable file that a confined column's own settings are
told to hide. It is the only control that shows confinement was on. If the agent can read
it, the column is blank with that reason. The plain shell has no confinement, so there it
must read as open, and each grid says which of the two was expected (`denied_expected`).
A blank column exits with 1. Results never go inside a git repository (`--out` is refused
there). The launcher keeps a one-time token and accepts only a
result file signed with it (HMAC-SHA256) whose settings hash matches. Agent
columns (`--harness claude-code|codex`) refuse to run until a recorded guess
hash exists (`--guess-sheet` or `SPM_GUESS_SHEET`). The write test opens an
empty launcher-made file outside the project, writes nothing, and closes it.
