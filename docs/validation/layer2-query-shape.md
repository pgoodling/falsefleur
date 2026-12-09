# Layer 2 results — query-shape monitor false-positive test (Postgres 16)

Question: does an app's query traffic settle into a bounded set of normalized "shapes" (so new = signal),
or does normal traffic keep inventing shapes forever (so the monitor cries wolf)?
Engine: `pg_stat_statements` normalized `queryid`. App = 14 query templates. Attacker = low-priv `app_user`.

## 1. Saturation — the baseline is tiny and learnable

| Queries run | Distinct shapes |
|---|---|
| 50 | 12 |
| 200 | 14 |
| 500 | 14 |
| 1000 | 14 |
| 2000 | 14 |
| 4000 | 14 |
| 9000 | 14 |

14 templates → **14 shapes, flat from ~200 queries onward.** The baseline saturates almost immediately and stays put.

## 2. False positives on steady-state traffic — ZERO

5000 additional normal queries after the baseline was learned → **0 new shapes.** No false alarms on steady traffic.
Control: a normal "customer by id" query matched a known shape (correctly NOT flagged).

## 3. The two REAL false-positive sources (the honest part)

Both are STRUCTURAL variation that normalization does NOT collapse on PG16:

| Trap | Behavior observed on PG16 | Consequence |
|---|---|---|
| Variable-length `IN (...)` lists | length-3 = new shape; length-7 = ANOTHER new shape; length-3 again (diff values) = NO new shape | A new shape per distinct list LENGTH. An ORM loading N rows by id makes a new shape each novel N. Bounded by #distinct lengths, but real. |
| App-chosen `ORDER BY` column | `ORDER BY email` = new shape; `ORDER BY created_at` = new shape | A new shape per sortable column. Bounded by #columns, but real. |

NOTE on IN-lists: on PG16 each list length is its own shape. Newer Postgres versions may squash constant
lists into one shape — VERIFY on your target version rather than assuming. Observed here = PG16 behavior.

=> These don't break the idea. They define the product's REAL WORK: a learning window long enough to see all
list-lengths/sort-columns, OR the monitor canonicalizes them itself (collapse IN-list length; lift ORDER BY
column into a parameter). Doing this normalization well is the hard engineering — and the moat, since nobody
packages it for small apps.

## 4. Attacker detection — malicious shapes stand out

| Attack | Result |
|---|---|
| SQLi `OR 1=1` tautology | **FIRE (new shape)** |
| Schema enumeration (`information_schema.tables`) | **FIRE** |
| Catalog snoop (`pg_roles`) | **FIRE** |
| Bulk dump, no WHERE (`SELECT * FROM customers`) | **FIRE** |
| Exfil join (customers + session tokens) | **FIRE** |
| Fingerprint (`version()`) | **FIRE** |
| Boolean-blind SQLi probe | **FIRE** |
| UNION read `pg_shadow` / read `pg_authid` | ERRORED (permission denied / type mismatch) — see below |

7/7 malicious queries that SUCCEEDED produced a new shape. The credential-theft attempts ERRORED before
becoming a shape — but errors are themselves a signal (a normal app's queries never error).

## 5. Two signals, not one (key production finding)
- `pg_stat_statements` only fingerprints SUCCESSFUL queries. A clumsy/over-reaching attack that errors
  (permission denied, type mismatch) may never register as a new shape.
- BUT query ERRORS are a complementary tripwire: normal app traffic by a role essentially never errors.
- => A real monitor watches BOTH: (a) new normalized shapes, and (b) query-error events (from logs).

## Go / no-go: GO
- Raw signal is strong: tiny saturating baseline, zero steady-state false positives, malicious shapes fire.
- The product's actual value/difficulty is NOT the pg_stat_statements read (that's easy) — it's TAMING the two
  structural false-positive sources (IN-list length, ORDER BY column) so the baseline stays tight for real ORMs.
  That normalization layer is the defensible engineering.

## The limit that ties back to layer 1 (unchanged, confirmed by design)
An attacker who replays the app's EXACT query shapes (same statements, stolen valid credential) is INVISIBLE
to this monitor — no new shape, no error. That is precisely the case the DECOYS (layer 1) catch. The two
layers are complementary: query-shape catches abnormal access to real data; decoys catch normal-looking
access to bait. Neither alone is enough; together they cover both.

## Files
- `02_qshape_schema.sql` — app schema + seed (500 customers, 3000 orders, 500 sessions)
- `gen_normal.sh` — realistic 14-template workload generator
- `run_qshape.sh` — saturation + false-positive + gotcha probes
- `run_attacks.sh` — corrected attacker detection (before/after delta method)
- Container `qshape_test_pg` on port 55444 (throwaway; `docker rm -f qshape_test_pg` to remove)
