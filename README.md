# falseflure

**Self-configuring deception for Postgres apps.** A *false lure*: point it at a
database and it plants a decoy that mimics your real data, learns the app's normal
query shapes, and alerts when anything touches the decoy or behaves abnormally. No
security expertise required.

Most deception tools assume an expert decides where to place the traps — which is
why they are all enterprise products. falseflure reads your schema and configures
its own deception, aiming it at the long tail of small Postgres/Supabase apps that
no deception product serves today.

> Status: early prototype. The core detection is validated (see
> [`docs/validation`](docs/validation)); the open to-do list is honest and in
> [`docs/concept.md`](docs/concept.md).

## Install (dev)

```bash
python -m venv .venv
.venv/Scripts/activate      # Windows;  source .venv/bin/activate on macOS/Linux
pip install -e .
```

This installs the `ff` command.

## Use

```bash
ff init   postgresql://user:pass@host:5432/db   # self-configure: place a decoy, learn the baseline
ff check  postgresql://user:pass@host:5432/db   # detect decoy reads, decoy-cred use, new query shapes
ff demo   postgresql://user:pass@host:5432/db   # simulate an attacker, watch alerts fire
ff status postgresql://user:pass@host:5432/db   # show what is installed
```

Alerts print to the console and to a `falseflure_alerts` table. Set
`FALSEFLURE_WEBHOOK=<url>` to also POST each alert as JSON.

## How `init` self-configures

1. **Reads the schema** and scores each real base table by column-name sensitivity
   (password / api_key / token / ssn / card score high; email / phone lower).
2. **Picks the most valuable-looking table** and **creates a decoy that mimics
   its shape**, seeded with juicy-looking fake rows (and a decoy credential if the
   table has a key-like column). The decoy `_decoy_<table>` is a view over a logging
   function, so every read records who, from where and when; the fake rows live in
   a locked-down `_decoy_<table>_data` table.
3. **Captures two baselines:** the decoy data table's read counter and the set of
   normal query shapes (via `pg_stat_statements`).

## What `check` detects

| Signal | Catches |
|---|---|
| `DECOY_READ` | Anyone reading the decoy (deterministic tripwire). One alert per read, carrying the session user, effective role, client address, application name and timestamp. |
| `DECOY_CREDENTIAL_USE` | A planted decoy key surfacing in a query (best-effort). |
| `NEW_QUERY_SHAPE` | A query shape the app never issues: SQLi, bulk dumps, schema enumeration, exfil. Each new shape alerts once. |

### Attribution on `DECOY_READ`

```
[ALERT] ...  DECOY_READ: decoy '_decoy_users' was read at 2026-12-09T14:46:07.931658+00:00  (source: user=app_reader addr=203.0.113.9 app=psql)
```

The same fields are stored in `falseflure_alerts` (`db_user`, `db_role`,
`client_addr`, `app_name`, `fired_at`) and sent in the webhook JSON. It needs no
extension, so it works on vanilla and managed Postgres. Limits:

- `client_addr` is what Postgres sees: empty for unix-socket connections, and the
  pooler's or API gateway's address when the client connects through one.
- The table owner or a superuser can read `_decoy_<table>_data` directly, skipping
  the view. So can a read inside a read-only transaction, where nothing can be
  logged. Both are still caught by the scan counter and alert as `DECOY_READ`
  without attribution.
- The decoy view is granted to `PUBLIC` so that a snooper can reach it. On
  platforms that expose the `public` schema over an API (e.g. Supabase), the decoy
  is reachable there too.

Run the end-to-end test against a throwaway Postgres with
`FALSEFLURE_TEST_DSN=postgresql://postgres:<pw>@localhost:5432/postgres pytest`.

## What it does *not* catch (by design)

An attacker who replays the app's **exact** query shapes using a valid stolen
credential is invisible to the shape monitor — which is precisely what the **decoy**
catches. The two mechanisms cover each other; neither alone is enough. Full
reasoning and the validation runs are in [`docs/`](docs).

## Validation

- [`docs/validation/layer1-decoys.md`](docs/validation/layer1-decoys.md) — decoy
  read/credential detection: deterministic (200/200), zero false positives, key
  finding that decoys must be a **separate table**, not decoy rows in a shared one.
- [`docs/validation/layer2-query-shape.md`](docs/validation/layer2-query-shape.md) —
  query-shape monitor: baseline saturates fast, zero steady-state false positives,
  7/7 attacker shapes detected, plus the two real false-positive sources to tame.

## License

Proprietary / all rights reserved during early development — see
[`LICENSE`](LICENSE). The distribution model is an open decision.
