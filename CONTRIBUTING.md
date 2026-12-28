# Contributing

Small tool, small rules.

## Before you open a PR

1. Keep it **zero-dependency**. Stdlib only — that is the whole point of this project.
   If a feature genuinely needs a library, open an issue first and explain why.
2. Test on Python 3.9 and 3.12.
3. Run the syntax check: `python -m py_compile bh.py`
4. Test against a target you control. Do not test against random hosts.

## Code style

- Follow the existing structure: `http()` → source functions → command handlers → `main()`.
- All network access goes through `http()` / `get_json()` so proxy and timeout handling
  stays consistent.
- Every new data source must return a `set` of normalized hosts/URLs and must never raise —
  catch, log `[-]`, continue.
- No ANSI colors, no `print()` outside `log()` / `banner()`.
- New secret patterns go in `SECRET_PATTERNS` as `(name, regex)` tuples.

## Commit messages

Conventional commits: `feat:`, `fix:`, `docs:`, `refactor:`, `perf:`, `chore:`.

## Scope

Contributions that add active attack capability (exploitation, payload delivery,
credential attacks) are out of scope. This is a recon tool.
