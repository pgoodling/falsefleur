# falsefleur

**Self-configuring deception for Postgres apps.** A *false lure*: point it at a
database and it plants a decoy that mimics your real data, learns the app's normal
query shapes, and alerts when anything touches the decoy or behaves abnormally. No
security expertise required.

Most deception tools assume an expert decides where to place the traps — which is
why they are all enterprise products. falsefleur reads your schema and configures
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
ff init    postgresql://user:pass@host:5432/db   # self-configure: place a decoy, learn the baseline
ff watch   postgresql://user:pass@host:5432/db   # monitor continuously (production mode)
ff check   postgresql://user:pass@host:5432/db   # one point-in-time scan (for cron / testing)
ff respond postgresql://user:pass@host:5432/db   # what to do about recent alerts (remediation briefing)
ff demo    postgresql://user:pass@host:5432/db   # simulate an attacker, watch alerts fire
ff status  postgresql://user:pass@host:5432/db   # show what is installed
```

Alerts print to the console and to falsefleur's own alert-log table. Set
`FALSEFLEUR_WEBHOOK=<url>` to also POST each alert as JSON (now including a
`severity` and a structured `response` plan).

### When something fires: `ff respond`

Detection without a next step is just anxiety. `ff respond` reads the alert log and
prints a prioritized briefing — most urgent first — that says what each alert means
and gives ready-to-run commands filled in with the actual attribution. For a decoy
read by role `scout`, for example, it hands you the exact SQL to see that role's live
sessions, terminate them, disable the login and rotate the secret, and review what
else the role can reach. The same plan (with a `severity`) rides along in the webhook
JSON, and a one-line headline appears under each live alert.

### Running in production

A single `check` is a point-in-time scan — nobody runs it by hand every few
seconds, so on its own it detects nothing *between* invocations. **`ff watch` is
the detector**: it loops `check` (default every 15s, `--interval N` to change),
surfacing decoy reads and the other signals to your console and webhook with low
latency. It is resilient — a database restart or network blip is logged and
retried, not fatal — and stops cleanly on Ctrl-C or `SIGTERM`, so a process
manager can supervise it:

```bash
# systemd:  ExecStart=/path/to/ff watch postgresql://.../db --interval 10
# docker:   CMD ["ff", "watch", "postgresql://.../db"]
# quick:    nohup ff watch postgresql://.../db >> ff.log 2>&1 &
```

(Decoy reads are logged the instant they happen by the decoy itself; `watch`
governs how quickly they're surfaced and alerted, not whether they're captured.)

## How `init` self-configures

1. **Reads the schema** and scores each real base table by column-name sensitivity
   (password / api_key / token / ssn / card score high; email / phone lower).
2. **Picks the most valuable-looking table** and **creates a decoy that mimics
   its shape**: same column names and types, seeded with plausible fake rows (and
   decoy credentials if the table has a key-like column). The decoy gets a
   natural-looking name chosen at random per install (`users_backup`,
   `legacy_users`, ...). It is a view over a logging function, so every read
   records who, from where and when. The fake rows, the function and the alert log
   live in a schema whose name is random per install (never the product name) and
   that no other role is granted, so nothing on disk identifies the tool.
3. **Captures the baselines:** the decoy's fingerprint, its data table's read
   counter, and the set of normal query shapes (via `pg_stat_statements`).

## What `check` detects

| Signal | Catches |
|---|---|
| `DECOY_READ` | Anyone reading the decoy (deterministic tripwire). One alert per read, carrying the session user, effective role, client address, application name and timestamp. |
| `DECOY_TAMPERED` | The decoy, its logging function or the alert log being dropped or altered, alert rows being deleted, or statistics being reset. |
| `DECOY_CREDENTIAL_USE` | A planted decoy key surfacing in a query (best-effort). |
| `NEW_QUERY_SHAPE` | A query shape the app never issues: SQLi, bulk dumps, schema enumeration, exfil. Each new shape alerts once. Shapes are **normalized** (variable-length `IN (...)` lists, `ORDER BY` columns and placeholder numbering are folded), so a real ORM's traffic saturates to a tight baseline instead of alerting per IN-list length or sort column. |

### Attribution on `DECOY_READ`

```
[ALERT] ...  DECOY_READ: decoy 'users_backup' was read at 2026-12-09T14:46:07.931658+00:00  (source: user=app_reader addr=203.0.113.9 app=psql)
```

The same fields are stored in the alert log (`db_user`, `db_role`, `client_addr`,
`app_name`, `fired_at`) and sent in the webhook JSON. Repeated reads from one source
between two checks are one alert with a count. It needs no extension, so it works on
vanilla and managed Postgres.

Each read is also written to the Postgres server log, tagged with the install's
schema name. The server log is not transactional, so that line survives when the
reader rolls back or uses a read-only transaction, where no row can be stored. Those
reads still alert through the scan counter, without attribution in the alert itself.

What it does and does not withstand, by attacker level, is in
[`docs/threat-model.md`](docs/threat-model.md). The matching tests are in
[`tests/test_redteam.py`](tests/test_redteam.py); run everything against a
throwaway Postgres with:

```bash
docker run -d --rm --name ff_test -e POSTGRES_PASSWORD=<pw> -p 127.0.0.1:55445:5432   postgres:16-alpine -c shared_preload_libraries=pg_stat_statements
FALSEFLEUR_TEST_DSN=postgresql://postgres:<pw>@127.0.0.1:55445/postgres pytest
```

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
