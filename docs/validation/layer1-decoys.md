# Layer 1 results — decoy-row read detection (Postgres 16)

Run: throwaway `postgres:16-alpine` in Docker, attacker simulated as a low-privilege `app_reader` role.
Mechanisms tested: **C** = decoy credential use; **E** = scan counters (`pg_stat_user_tables`).

## The grid (FIRE = detected, ---- = silent)

| Access path | C | E (on decoy table) |
|---|---|---|
| 1. `SELECT *` full dump of decoy table | ---- | **FIRE** |
| 2. Targeted `WHERE id=` on decoy table | ---- | **FIRE** |
| 3. Single column of decoy table | ---- | **FIRE** |
| 4. `SELECT *` on shared table (incl. decoy row) | ---- | FIRE* |
| 5. Decoy ROW only, in shared table | ---- | FIRE* |
| 6. `COPY decoy_customers TO STDOUT` (exfil) | ---- | **FIRE** |
| 7. Read decoy api_key but never use it | ---- | FIRE* (via decoy table) |
| 8. Present stolen decoy key to auth path | **FIRE** | — |

\* On the SHARED `customers` table, E's "FIRE" is meaningless — see false-positive result below.

## The decisive confirmations

| Test | Result | Meaning |
|---|---|---|
| E on **dedicated decoy table**, 200 reads | **200/200 detected** | Deterministic tripwire |
| E on dedicated decoy table, normal traffic | **stayed silent (5→5)** | Zero false positives — any fire = real intrusion |
| E on **shared** `customers` table, normal traffic | **fired (8→13)** | FALSE POSITIVE — E is useless on a table the app reads |
| C (decoy key used), 200 presentations | **200/200 detected** | Deterministic |
| C, real key used 200x | **0/200 false alerts** | Zero false positives |

## What this proves (go/no-go: GO)

1. **The tripwire fires, deterministically.** Both C and E hit 200/200 in their proper home. This is the near-certainty layer 1 was supposed to establish — a tripwire, not a probabilistic guess.

2. **The product shape is now settled by evidence, not opinion:**
   - **Decoys must be a SEPARATE table (or schema), never decoy rows mixed into a real table.** A dedicated decoy table makes E perfect; a decoy row in a shared table makes E a false-positive machine. This is the single most important design finding.
   - **Two mechanisms, two jobs:** E catches the READ (someone browsing/dumping the decoy table). C catches the USE (someone who stole a decoy credential and tried it). They're complementary, not redundant.

3. **The honest "what it does NOT catch" list (for docs + liability):**
   - Path 7: an attacker who reads a decoy credential but never uses it is caught by E (they read the table) but NOT by C. If the decoy lived only as a row in a shared table with no dedicated-table backing, that read would be invisible to C. => dedicated decoy table is what closes this.
   - E tells you the decoy table was read, and (with role/connection logging) by whom — but a plain counter is coarse; production needs per-event logging (pgAudit or a logging view) to capture WHO and WHEN, not just that it happened.
   - Neither mechanism catches an attacker who reads ONLY real rows and never touches a decoy or decoy key. That's the query-shape monitor's job (idea #1) — confirms the layered design.

## Mechanism E caveat for production
Scan counters (`seq_scan+idx_scan`) proved reliable here and update fast (PG15+ shared-memory stats).
But counters are coarse: they say "the decoy table was read," not who/when/what row.
For a real product, the dedicated-decoy-table approach should be backed by per-event capture
(a logging view over the decoy table, or pgAudit) so each alert carries source attribution.
Attribution WAS captured by mechanism C here (role + supplied connection tag, e.g. 'attacker-conn-203.0.113.9').

**Update (issue #1 and hardening):** implemented as a logging view. The lure is a
view in `public` with a random natural name, over a `SECURITY DEFINER` function that
records `session_user`, effective role, `inet_client_addr()`, `application_name` and
`clock_timestamp()` per read. Function, fake rows and alert log live in a schema with a
random per-install name (never the product name), granted to nobody. E now watches the data table and only reports reads with no
logged event. pgAudit was not used: it needs an extension and log access that managed
Postgres often lacks. See `docs/threat-model.md` and `tests/test_redteam.py`.

## Files
- `01_schema.sql` — schema, decoys, mechanisms C & E, attacker role
- `run_test.sh` — the access-path grid
- Container `decoy_test_pg` on port 55443 (throwaway; `docker rm -f decoy_test_pg` to remove)
