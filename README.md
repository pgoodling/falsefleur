# falsefleur

**Self-configuring deception for Postgres apps.** Point it at a database and it
plants a decoy that mimics your real data, learns the app's normal query shapes,
and alerts the moment anything touches the decoy or behaves abnormally. No security
expertise required — it reads your schema and configures its own traps.

Most deception tools assume an expert decides where to place the traps, which is why
they're all enterprise products. falsefleur aims at the long tail of small
Postgres/Supabase apps that no deception product serves today: turn it on in a
couple of minutes, get expert-placed deception for free.

```bash
pip install falsefleur
```

> **Status: early alpha.** The core detection is validated against Postgres 16
> (deterministic decoy reads, a query-shape baseline that saturates with zero
> steady-state false positives — see [Validation](#validation)). The honest to-do
> list: poll-based rather than event-driven, crude sensitivity scoring, and
> best-effort credential detection. Try it on a staging database first.

## Quickstart

```bash
pip install falsefleur

# 1. Self-configure: read the schema, plant a decoy, learn the query baseline.
ff init  postgresql://user:pass@host:5432/db

# 2. Monitor continuously (this is the detector — see "Running in production").
ff watch postgresql://user:pass@host:5432/db

# 3. In another shell, prove it works: simulate an attacker and watch alerts fire.
ff demo  postgresql://user:pass@host:5432/db
```

That's the whole loop: `init` sets the traps, `watch` surfaces trips, `demo` shows
you what a trip looks like before a real one happens.

## Commands

```bash
ff init    postgresql://.../db   # self-configure: place a decoy, learn the baseline
ff watch   postgresql://.../db   # monitor continuously (production mode)
ff check   postgresql://.../db   # one point-in-time scan (for cron / testing)
ff respond postgresql://.../db   # what to do about recent alerts (remediation briefing)
ff demo    postgresql://.../db   # simulate an attacker, watch alerts fire
ff status  postgresql://.../db   # show what is installed
```

Alerts print to the console and to falsefleur's own alert-log table. Set
`FALSEFLEUR_WEBHOOK=<url>` to also push each alert off-box; the URL is
auto-detected:

- a **Slack** incoming-webhook URL (`hooks.slack.com/...`) gets a formatted Slack message,
- a **Discord** webhook URL (`discord.com/api/webhooks/...`) gets a Discord embed,
- any other URL gets the raw JSON (a `severity` and a structured `response` plan) for a custom receiver.

So notifications are turnkey: paste a Slack or Discord webhook URL and alerts
reach your phone with no receiver to build. Confirm the wiring before you trust
it with a real alert:

```bash
export FALSEFLEUR_WEBHOOK="https://hooks.slack.com/services/..."
ff test-alert     # sends one synthetic alert through the webhook (no database)
```

### Installing from source

```bash
python -m venv .venv
.venv/Scripts/activate      # Windows;  source .venv/bin/activate on macOS/Linux
pip install -e .
```

## What `check` detects

| Signal | Catches |
|---|---|
| `DECOY_READ` | Anyone reading the decoy (deterministic tripwire). One alert per read, carrying the session user, effective role, client address, application name and timestamp. |
| `DECOY_TAMPERED` | The decoy, its logging function or the alert log being dropped or altered, alert rows being deleted, or statistics being reset. |
| `DECOY_CREDENTIAL_USE` | A planted decoy key surfacing in a query (best-effort). |
| `NEW_QUERY_SHAPE` | A query shape the app never issues: SQLi, bulk dumps, schema enumeration, exfil. Each new shape alerts once. Shapes are **normalized** (variable-length `IN (...)` lists, `ORDER BY` columns and placeholder numbering are folded), so a real ORM's traffic saturates to a tight baseline instead of alerting per IN-list length or sort column. |
| `ERROR_SPIKE` | A burst of failed/rolled-back transactions (`pg_stat_database`) well above the learned baseline — the early warning for probing, since a normal app rarely errors but SQLi, fuzzing and schema enumeration fail constantly. Coarse and **unattributed** by design (it works on managed Postgres with no log access), so it points you at the decoy/shape alerts rather than standing alone. Conservative by default; tune with `ff init --sensitivity low\|normal\|high`. |

### Attribution on `DECOY_READ`

```
[ALERT] ...  DECOY_READ: decoy 'users_backup' was read at 2026-12-09T14:46:07+00:00  (source: user=app_reader addr=203.0.113.9 app=psql)
```

The same fields are stored in the alert log (`db_user`, `db_role`, `client_addr`,
`app_name`, `fired_at`) and sent in the webhook JSON. Repeated reads from one source
between two checks collapse to one alert with a count. It needs no extension, so it
works on vanilla and managed Postgres.

Each read is also written to the Postgres server log, tagged with the install's
schema name. The server log is not transactional, so that line survives when the
reader rolls back or uses a read-only transaction, where no row can be stored. Those
reads still alert through the scan counter, without attribution in the alert itself.

### When something fires: `ff respond`

Detection without a next step is just anxiety. `ff respond` reads the alert log and
prints a prioritized briefing — most urgent first — that says what each alert means
and gives ready-to-run commands filled in with the actual attribution. For a decoy
read by role `scout`, for example, it hands you the exact SQL to see that role's live
sessions, terminate them, disable the login and rotate the secret, and review what
else the role can reach. The same plan (with a `severity`) rides along in the webhook
JSON, and a one-line headline appears under each live alert.

## Running in production

A single `check` is a point-in-time scan — nobody runs it by hand every few seconds,
so on its own it detects nothing *between* invocations. **`ff watch` is the
detector**: it loops `check` (default every 15s, `--interval N` to change), surfacing
decoy reads and the other signals to your console and webhook with low latency. It is
resilient — a database restart or network blip is logged and retried, not fatal — and
stops cleanly on Ctrl-C or `SIGTERM`, so a process manager can supervise it:

```bash
# systemd:  ExecStart=/path/to/ff watch postgresql://.../db --interval 10
# docker:   CMD ["ff", "watch", "postgresql://.../db"]
# quick:    nohup ff watch postgresql://.../db >> ff.log 2>&1 &
```

(Decoy reads are logged the instant they happen by the decoy itself; `watch` governs
how quickly they're surfaced and alerted, not whether they're captured.)

## How `init` self-configures

1. **Reads the schema** and scores each real base table by column-name sensitivity
   (password / api_key / token / ssn / card score high; email / phone lower).
2. **Picks the most valuable-looking table** and **creates a decoy that mimics its
   shape**: same column names and types, seeded with plausible fake rows (and decoy
   credentials if the table has a key-like column). The decoy gets a natural-looking
   name chosen at random per install (`users_backup`, `legacy_users`, ...). It is a
   view over a logging function, so every read records who, from where and when. The
   fake rows, the function and the alert log live in a schema whose name is random per
   install (never the product name) and that no other role is granted, so nothing on
   disk identifies the tool.
3. **Captures the baselines:** the decoy's fingerprint, its data table's read counter,
   and the set of normal query shapes (via `pg_stat_statements`).

## What it does *not* catch (by design)

An attacker who replays the app's **exact** query shapes using a valid stolen
credential is invisible to the shape monitor — which is precisely what the **decoy**
catches. The two mechanisms cover each other; neither alone is enough.

## Validation

Validated against Postgres 16, with the red-team cases in
[`tests/test_redteam.py`](tests/test_redteam.py):

- **Decoy reads** — deterministic detection (200/200), zero false positives. Key
  finding: decoys must be a **separate table**, not decoy rows mixed into a shared
  one.
- **Query-shape monitor** — the baseline saturates fast and holds flat (14 query
  templates → 14 shapes, stable from ~200 through 9000 queries), zero steady-state
  false positives, 7/7 attacker shapes detected.

Run the full suite against a throwaway Postgres:

```bash
docker run -d --rm --name ff_test -e POSTGRES_PASSWORD=<pw> -p 127.0.0.1:55445:5432 \
  postgres:16-alpine -c shared_preload_libraries=pg_stat_statements
FALSEFLEUR_TEST_DSN=postgresql://postgres:<pw>@127.0.0.1:55445/postgres pytest
```

## License

[GNU AGPL-3.0-or-later](LICENSE). Free to use, modify and self-host; if you run a
modified version as a network service, you must offer users its source. For a
commercial license without the AGPL obligations, open an issue.
