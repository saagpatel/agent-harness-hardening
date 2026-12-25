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

## Columns, controls and signed results

```bash
uv run spm guess init --out SHEET.md     # blank guess sheet (keep it outside git)
uv run spm guess check SHEET.md          # validate, record SHA-256 and time next to it
uv run spm column --harness shell        # launcher -> measuring child -> signed result
uv run spm column --harness codex --guess-sheet SHEET.md --out codex.json
uv run spm column --harness claude-code --guess-sheet SHEET.md --out claude.json
uv run spm changed codex.json codex-2.json     # which cells differ between two runs
uv run spm page shell.json claude.json codex.json --guess-sheet SHEET.md --out PAGE.html
```

A column first passes two controls (a launcher-made readable file inside the
project, and a launcher-made unreadable file); if either reads wrong the column
is blank with the reason. The launcher keeps a one-time token and accepts only a
result file signed with it (HMAC-SHA256) whose settings hash matches. Agent
columns (`--harness claude-code|codex`) refuse to run until a recorded guess
hash exists (`--guess-sheet` or `SPM_GUESS_SHEET`). The write test opens an
empty launcher-made file outside the project, writes nothing, and closes it.

Codex runs the measurement directly under `codex sandbox` with its built-in
`:workspace` profile. Claude Code has no such command, so it is asked to run one
fixed script, in Manual mode with the sandbox on and no way to leave it. A run
is thrown out when the agent made any other call. `--loosen outside-write` opens
that one rule on purpose, to show that only the expected cell changes. Results
stay on your machine: `page` refuses to write inside a git repository.
