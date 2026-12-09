# Threat model: what falsefleur withstands, and what it does not

falsefleur is a smoke detector, not a lock. It promises to notice an intruder, not
to stop one. This page says which intruders it notices. Every row is backed by a
test in `tests/test_redteam.py`; a bypass someone finds becomes a new test there.

The design assumes the attacker has read this page and the source.

## Level 1: a low-privilege role (stolen app credential, SQL injection)

| Technique | Outcome |
|---|---|
| Read the lure any way: `SELECT`, one column, `count(*)`, subquery, CTE, join, `UNION` injection, blind injection, `COPY`, temp-table copy, cursor, prepared statement, `EXPLAIN ANALYZE` | Alert with user, role, address, application, time |
| Spoof `application_name` | Still attributed to the real session user |
| Read inside a transaction that is rolled back, or read-only | Alert without attribution; who/where is in the server log line |
| Flood the lure with reads | Log rows capped per check interval; one alert per source with a count; the rest counted |
| Read the fake rows or call the logging function directly, skipping the lure | Refused (no access to the `falsefleur` schema) |
| Read, delete or truncate the alert log | Refused |
| Drop or redefine the lure or its function | Refused |
| Reset statistics, silence the server log | Refused |
| Hide a query from the shape monitor by mentioning falsefleur's objects in a comment | No effect; alerts as a new shape |

## Level 2: the role that owns the schema (stolen admin or migration credential)

This attacker cannot be stopped inside the database; the goal is to notice.

| Technique | Outcome |
|---|---|
| Read the fake rows directly | Alert without attribution |
| Drop or alter the lure, the function, the alert log or the schema | `DECOY_TAMPERED`, once |
| Delete or truncate alert rows | `DECOY_TAMPERED` |

## Level 3: superuser

| Technique | Outcome |
|---|---|
| Reset statistics to erase the scan counter | `DECOY_TAMPERED` |

## Known gaps

1. **The lure can be told apart from a real table without reading it.** It is a view
   over a function, and `information_schema.tables`, `pg_views` and `pg_proc` show
   that to any role. Mitigation: those catalog queries are shapes the app never sends,
   so the shape monitor alerts, but only where `pg_stat_statements` is available.
2. **Attribution is lost when no row can be stored** (rollback, read-only
   transaction, log cap reached). The read still alerts. The server log line has the
   attribution, but `check` does not read server logs.
3. **An owner can read the lure and delete just that row before the next check.**
   The read still alerts through the scan counter, without attribution, and the
   deletion itself goes unnoticed.
4. **Everything is polled.** An owner or superuser who reads, then restores every
   object and counter to its prior state between two checks, leaves only server-log
   lines. Alerts that leave the database promptly (webhook, frequent checks) narrow this.
5. **A superuser can do anything**, including editing the server log on the host.
6. **`client_addr` is what Postgres sees:** empty on unix sockets; the pooler's or
   API gateway's address behind one.
7. **An attacker who never touches the lure and replays the app's exact query shapes
   is invisible.** That is the stated limit of the design.
8. **Decoy email addresses use the reserved `.example` domain**, which a careful
   reader of the rows may recognise as fake. They have read the lure by then.
9. **The decoy credential check is best-effort:** `pg_stat_statements` replaces
   literals with placeholders, so a decoy key used as a query constant is usually not
   visible there.
10. **Only the `public` schema is scanned and protected.**
11. **The lure is granted to `PUBLIC`.** On platforms that expose `public` over an
    API (e.g. Supabase) it is reachable there.
12. **The state file is local and unauthenticated.** Whoever can edit it can blind
    `check`.
13. **A non-standard schema is visible, though it no longer names the product.**
    The schema name is now random per install (e.g. `_310e08b5bd3f`), so
    `pg_namespace` no longer reveals that *falsefleur* is installed, and the black-box
    run below confirms no product-named schema leaks. A low-privilege role still can't
    read anything in it. Residual: a reader of `pg_namespace` sees that *some* extra
    schema exists — you cannot hide a schema's existence from someone who can read the
    catalog — so a very determined attacker may still infer that something is watching.
    Reducing that further (e.g. a name that mimics a common extension's) is possible
    but has diminishing returns.

## Black-box exercise

`scratchpad/redteam_blackbox.py` (see `docs/validation/redteam-blackbox.md`) plays an
attacker holding only one low-privilege login, with no source and no state file. In a
run on 2026-12-09 it: enumerated `public`; inspected view definitions to flag likely
traps; read the lure committed, rolled-back and read-only; guessed the old product
schema name and enumerated schemas; and dumped every real table while avoiding the
flagged trap. falsefleur caught every data access — the committed lure read with full
attribution, the uncommitted lure reads via the scan counter without attribution, and
all recon and real-table dumps as new query shapes. Guessing `falsefleur.*` failed (the
schema is random), and no product-named schema was visible. The install's own schema
could not be read.
