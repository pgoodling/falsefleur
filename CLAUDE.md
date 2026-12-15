# falsefleur — project notes for Claude

Self-configuring deception (decoy tables + query-shape baseline) for Postgres apps.
Published to PyPI as `falsefleur`, AGPL-3.0, public repo `pgoodling/falsefleur`.
The checkout folder is still named `falseflure` (old name); the package is `falsefleur`.

**This is a Python CLI, not a Next.js app.** The global Next.js/Supabase defaults
mostly don't apply here, as noted below.

## Layout

- `src/falsefleur/` is the package. `cli.py` holds the `ff` entry point and the `cmd_*`
  commands (init, check, watch, respond, demo, status, test-alert). The other modules
  are `monitor.py`, `decoy.py`, `response.py`, `alerts.py`, `schema.py` and `state.py`.
- `tests/` holds the pytest suite. `conftest.py` provides the `env` fixture: a fresh
  database plus an attacker role, with `ff init` already run.
- `RELEASE.md` covers the PyPI release steps. **Paul uploads to PyPI himself.** Never
  run `twine upload` or handle his token.

## Dev setup

- Python 3.12 venv at `.venv` (supports 3.9+). Editable install:
  `.venv\Scripts\pip install -e ".[dev]"`
- **Dev server / port:** none. It's a CLI. Run it with `.venv\Scripts\ff <command> <dsn>`.

## Tests

- Unit tests (no database needed; the DB tests skip themselves):
  `.venv\Scripts\python -m pytest`
- Full suite, including the DB tests: start a throwaway Postgres 16 with
  pg_stat_statements, then set `FALSEFLEUR_TEST_DSN`:
  ```powershell
  docker run -d --rm --name ff_test -e POSTGRES_PASSWORD=<pw> -p 127.0.0.1:55445:5432 postgres:16-alpine -c shared_preload_libraries=pg_stat_statements
  $env:FALSEFLEUR_TEST_DSN = "postgresql://postgres:<pw>@127.0.0.1:55445/postgres"
  .venv\Scripts\python -m pytest
  docker stop ff_test
  ```
- **The test DSN must point at a throwaway server.** The fixture runs `CREATE DATABASE`,
  `CREATE ROLE` and `DROP DATABASE ... WITH (FORCE)` on it. Never point it at Paul's
  other local stacks (such as the `threshold-rig` Supabase on 55322 or
  `topic-workbench-db` on 5433) or at any real database.
- UI tests: none. There is no browser UI, so Playwright doesn't apply. pytest is the
  whole suite.
- Coverage map: `tests/COVERAGE.md`.

## Lint

None configured yet. There is no ruff or flake8 in `pyproject.toml` or `.venv`.
"Go green" here means pytest passes.

## Supabase / databases

- This project has **no Supabase project of its own**, so it has no dev/production
  split. It's a tool that users point at *their* Postgres or Supabase database.
- `ff init` and `ff demo` **write to the target database**: they create a schema, a
  decoy view, a function and an alert table. Only run them against a throwaway DB or
  one Paul names explicitly.
- `.falsefleur_state.json` (and the legacy `.falseflure_state.json`) hold live
  schema and lure names. They're gitignored and must never be committed or pasted
  into issues.

## Worktrees

- No `.worktreeinclude` is needed. There are no `.env` files to copy, and the test
  DSN and webhook URL come from environment variables.
- **Gotcha:** the main `.venv` has an *editable* install pointing at
  `C:\Code\falseflure\src`. Running it from a worktree tests the **main checkout's**
  code, not the worktree's. In a worktree, make its own venv first:
  ```powershell
  python -m venv .venv; .venv\Scripts\pip install -e ".[dev]"
  ```
  Don't copy `.venv` via `.worktreeinclude`. Its launchers and `.pth` hard-code the
  main checkout's paths.
