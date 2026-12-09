# Layer 1 test plan — decoy-row read detection (Postgres)

Goal: prove the tripwire fires deterministically. Touch a decoy → an alert is produced, every time,
across every path a real attacker could use to read it. This is pass/fail, not probabilistic.

## The core problem this plan exists to solve
Postgres fires triggers on INSERT/UPDATE/DELETE but NOT on SELECT (reads). A plain read of a decoy row
is silent by default. So there is no single "decoy read detector" — there are candidate mechanisms, and
layer 1's real purpose is to find which one(s) fire reliably across all access paths. Test the mechanisms,
pick the winner(s), document what each misses.

## Candidate detection mechanisms (test each)

| # | Mechanism | How it detects a read | Likely strength | Likely weakness |
|---|-----------|----------------------|-----------------|-----------------|
| A | **pgAudit / log scraping** | Log every statement; watch logs for any access to the decoy table/row | Catches raw SELECTs | Needs log access + a tailing service; log volume; latency |
| B | **Decoy as a VIEW over a logging function** | Reading the "row" calls a SET-returning function that logs as a side effect | Fires exactly on read, in-DB | A savvy attacker reading base tables directly bypasses the view |
| C | **Decoy credential, not a row** (fake API key / password hash stored in a real-looking row) | Detection happens when the *stolen value is USED* elsewhere, not on the DB read | Cleanest signal, near-zero false positives | Only fires if attacker exfiltrates AND tries to use it |
| D | **RLS policy w/ logging side-effect function** | Policy evaluation on the decoy row calls a logging function | In-DB, no log scraping | Fragile; depends on policy eval actually running; may not fire on all paths |
| E | **Decoy table + scheduled diff of pg_stat_user_tables** | seq_scan / idx_scan counters on the decoy table increment when read | No triggers needed, simple | Coarse (counts, not who/when); polling latency; misses nothing-touched-it certainty |

Expectation going in: C is the most reliable signal but narrowest; A is the most general but operationally heaviest;
B/E are the interesting middle. Layer 1 decides the ranking with evidence, not guesses.

## Test harness

- Disposable Postgres (Docker, matching Supabase's major version — currently PG 15/16/17; test the ones you'll support).
- Seed script: one realistic decoy row in a decoy context + the chosen detection mechanism installed.
- A collector that records "alert fired: yes/no, timestamp, source info" for each mechanism.
- A runner that executes each access path below N times (e.g. 1000) and asserts the alert count == N.
- Record per mechanism: fire rate, mean/95th-percentile latency (touch → alert), and what source info it captured.

## Access-path matrix (the heart of layer 1)
An attacker won't read the decoy the one way you expect. Every mechanism must be tested against EACH path,
because a tripwire that fires on `SELECT *` but not on a targeted `WHERE` is not a tripwire.

1. `SELECT * FROM table` (full scan — attacker dumping everything)
2. `SELECT ... WHERE id = <decoy>` (targeted — forces index path)
3. `SELECT ... WHERE <other col> = <decoy value>` (different index / seq scan)
4. `SELECT col FROM table` (only the decoy column, not the row as a whole)
5. Read via a JOIN that includes the decoy row
6. Read via the app's own API/ORM (PostgREST/Supabase client), not raw SQL
7. Read via a different role/connection (service key vs anon key vs direct psql)
8. `COPY table TO ...` / `pg_dump` (bulk exfiltration — a very common real attack step)
9. Read inside a transaction that is later ROLLED BACK (did they still "see" it? did it still fire?)
10. Read through a cached/prepared statement

For each (mechanism × path): fire or no-fire. The output is a grid. The winning mechanism is the one with the
most "fire" cells; the documentation (and your honest marketing) is the list of "no-fire" cells.

## Assertions (what "pass" means)
- Chosen mechanism fires on paths 1, 2, 3, 8 at minimum (the dump + targeted-read paths that matter most). 1000/1000.
- Zero alerts when the decoy is NOT touched over a long idle + normal-traffic window (feeds into layer 2).
- Latency touch→alert under a stated bound (define it — e.g. < 5s for log-based, near-instant for in-DB).
- Each alert captures at least: which decoy, when, and whatever source info the path exposes (role, connection).

## Deliverable of layer 1
1. The mechanism × access-path grid (the evidence).
2. A chosen primary mechanism (likely a COMBINATION — e.g. C for credentials + A or E for row reads).
3. A written list of paths that DON'T fire → becomes the "what this does not catch" section of the product docs.
4. A go/no-go: if no mechanism fires reliably on the bulk-dump + targeted-read paths, the decoy-row idea is
   weaker than hoped and the query-shape monitor (#1) or decoy-credential approach (C) becomes the lead.

## Why this gives real confidence
Layer 1 is deterministic: a tripwire fires or it doesn't, and you run it thousands of times. The grid turns
"I hope it works" into "here is exactly what fires and what doesn't." That same grid is your honest product
spec AND your liability protection — you are documenting the limits, not hiding them.

## Not in scope for layer 1
False-positive rate on real traffic (layer 2), adversarial evasion by a human attacker (layer 3),
real-world messiness (layer 4). Layer 1 only answers: does the trap fire, on every path, every time?
