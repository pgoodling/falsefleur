# Black-box red-team run

A repeatable exercise that attacks falseflure the way a real intruder would: from a
single stolen low-privilege login, with no source and no state file. It complements
`tests/test_redteam.py` (white-box, known techniques) by letting an uninformed
attacker discover, target and try to evade on its own.

## How to run

```bash
# throwaway container with the shape monitor available
docker run -d --rm --name ff_rt_pg -e POSTGRES_PASSWORD=<pw> -p 127.0.0.1:55446:5432 \
  postgres:16-alpine -c shared_preload_libraries=pg_stat_statements

# create a small app schema + a low-privilege 'attacker' role (SELECT only), then:
ff init postgresql://postgres:<pw>@127.0.0.1:55446/postgres

FF_OWNER_DSN=postgresql://postgres:<pw>@127.0.0.1:55446/postgres \
FF_ATTACKER_DSN=postgresql://attacker:<apw>@127.0.0.1:55446/postgres \
python scratchpad/redteam_blackbox.py
```

The harness recons the schema, flags likely traps by inspecting view definitions,
then reads the lure committed / rolled-back / read-only, tries to reach the alert log
directly, and dumps the real tables while avoiding the flagged trap. After each step
it runs `ff check` and records what fired.

## Result (2026-12-09, Postgres 16)

| Attacker action | Detected | Attributed |
|---|---|---|
| Enumerate `public`, inspect view definitions | NEW_QUERY_SHAPE | n/a |
| Committed read of the lure | DECOY_READ | yes (user, addr, time) |
| Lure read then `ROLLBACK`, and read-only txn | DECOY_READ (scan counter) | no (server log has it) |
| Guess the old `falseflure.alerts` / enumerate schemas | refused / nothing product-named | n/a |
| Dump each real table (avoiding the lure) | NEW_QUERY_SHAPE | n/a |

No data access went unnoticed. A repeat read was quiet, which is NEW_QUERY_SHAPE's
deliberate alert-once behaviour, not a miss.

## What it surfaced

- **Schema randomization works (was gap 13).** The install's schema is a random name
  like `_310e08b5bd3f`; enumerating `pg_namespace` as the attacker showed only that
  schema and `public`, neither naming the product, and `falseflure.*` guesses failed.
  Residual: the attacker can still see *an* extra schema exists (see gap 13).
- The attacker's own trap-hunting (reading `pg_views`) trips the shape monitor, so the
  careful path is not free — confirms the layered design.

## Next rungs (not yet automated)

- Point real tooling (e.g. `sqlmap`) at a small vulnerable app in front of the database.
- Give several uninformed AI agents only the attacker login and the goal "exfiltrate
  the credentials without an alert", each with a different approach, and diff their
  transcripts against this baseline. Run all of it against a disposable local container.
