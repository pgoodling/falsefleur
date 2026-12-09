# Security product ideas — running list

Constraint: software only, buildable by one person, aimed at small web apps / small businesses.

## THESIS (unifying bet): self-configuring deception
Every deception tool today assumes an expert places the traps — that's why they're all enterprise products.
But an app's own database schema already reveals where the valuable data is and what a normal query looks like.
A tool could read the schema, place the decoys, and learn the query baseline AUTOMATICALLY — so a solo dev gets
expert-placed deception with zero security knowledge, turned on in 5 minutes.
The niche isn't a new trap; it's the first deception a non-expert can turn on. Bridges deception from enterprise
to the long tail of small apps (tightest fit: Supabase/Postgres indie apps).
Combination that forms the product: funnel (#5) decides where → decoys+query-shape (#1,#2) detect when →
vuln radar (#4) catches front-door → response coach (#6) says what to do → seeded identities (#3) catch unseen breach.
Defensible because boring for big vendors to assemble and aimed at a customer they ignore.
TODO: verify nobody already does auto-placed, schema-aware deception for small apps.

## PROTOTYPE BUILT & WORKING — deceptor.py (see README.md)
End-to-end proof of the thesis, run live against PG16:
- `init` reads schema, scores tables by column sensitivity, auto-creates a decoy table mimicking the
  top table + decoy rows, captures decoy-read baseline (mech E) + query-shape baseline (layer 2).
- `check` detects DECOY_READ, DECOY_CREDENTIAL_USE, NEW_QUERY_SHAPE. Alerts to console + table + optional webhook.
- `demo` simulates an attacker; verified: silent on normal traffic, fired 3 alerts on snooping, alert-once.
Bugs found & fixed while building (= the real engineering, now understood):
  1. must not read the decoy during init (scan-counter lag → false positive) — fixed by collecting keys in-code.
  2. monitor must exclude its OWN queries (pg_stat_statements/pg_stat_user_tables/deceptor_alerts) or it flags itself — fixed.
  3. new shapes must alert ONCE (track alerted set) not every check — fixed.
  4. schema scan must restrict to real BASE TABLES (not views/extension objects) — fixed.
Open limits (honest to-do): poll-based not continuous; keyword scoring crude; mechanism C needs a key-like column + key surfacing; new-shape "learning mode" needed for deploys.
DONE: decoy-read attribution (who/where/when per read) via a logging view, scan counter kept as backstop — see layer1-decoys.md.
Confirmed blind spot (by design): attacker replaying app's exact shapes w/ valid stolen cred is invisible to shape monitor → decoy catches it.

## Front-runners

### 1. Query-shape monitor ("the app's sound")  [LAYER 2 PROTOTYPE RUN — GO. See layer2-results.md]
- Learn the fixed set of query shapes an app sends its database; alert on any new shape (stolen key, injection, insider).
- Raw signal: Postgres `pg_stat_statements` normalized query IDs.
- Limits: misses attackers who replay the app's own queries; deploys add legitimate new shapes; needs extra logging to tie an alert to a source.
- Unverified: whether a self-serve product already exists for small Postgres/Supabase apps.
- PROVEN (PG16):
  - Baseline SATURATES fast: 14 templates → 14 shapes, flat from ~200 queries through 9000. Tiny, learnable.
  - ZERO false positives on 5000 steady-state queries.
  - Attacker detection 7/7 on successful malicious shapes (SQLi tautology, bulk dump, schema enum, catalog snoop, exfil join, fingerprint, boolean-blind probe).
  - Credential-theft attempts (pg_shadow/pg_authid) ERRORED before becoming a shape → errors are a SECOND signal. Real monitor watches new-shapes AND query-errors.
  - TWO REAL false-positive sources (structural, not collapsed by pg_stat_statements on PG16): variable-length IN-lists (new shape per distinct length) and app-chosen ORDER BY columns (new shape per column). Bounded but real.
  - KEY: the product's value/difficulty is NOT reading pg_stat_statements (easy) — it's the NORMALIZATION LAYER that tames IN-list length + ORDER BY so the baseline stays tight for real ORMs. That's the defensible engineering / moat.
  - BUILT: monitor.normalize_query folds variable-length `IN (...)` lists, (top-level) ORDER BY column/direction lists, and placeholder numbering (so folding an IN-list doesn't shift a trailing `LIMIT $n`). Shape identity is now a fingerprint of the normalized text, not the raw queryid; SHAPE_SCHEME lets `check` re-baseline across scheme bumps instead of flooding. Covered by test_shape_normalization.py (pure + live). Remaining: GROUP BY and multi-statement edge cases left distinguishing by design.
  - Confirms layered design: an attacker replaying the app's EXACT shapes is invisible here → that's the decoys' job (#2).

### 2. Decoys for small web apps  [LAYER 1 PROTOTYPE RUN — GO. See layer1-results.md]
- Decoy rows, fake API keys, fake admin account, fake `/admin` or `/backup.sql` route; alert on any touch.
- Gap: existing vendors (Thinkst, Tracebit, Acalvio, GitGuardian) cover networks, cloud accounts and code repos, not the app's own database.
- Hard part: detecting reads in Postgres; keeping decoys out of the app's analytics and emails.
- Competitor to beat: free Canarytokens.
- PROVEN (PG16, 200/200 deterministic, 0 false positives):
  - Mechanism C (decoy credential USE) and Mechanism E (scan-counter on a DEDICATED decoy table) both fire reliably.
  - KEY DESIGN FINDING: decoys must be a SEPARATE table/schema, NOT decoy rows mixed into a real table. Dedicated table → E is perfect; decoy row in a shared table → E is a false-positive machine (fires on normal traffic).
  - Two jobs: E catches the READ (browsing/dumping the decoy table), C catches the USE (stolen decoy credential presented to auth). Complementary.
  - Does NOT catch: attacker reading ONLY real rows and never touching a decoy → that's the query-shape monitor's job (#1). Confirms the layered design.
  - Production note: counters are coarse (say "table was read", not who/when) → back the dedicated decoy table with per-event capture (logging view or pgAudit) for attribution. C already captured source (role + connection tag).

### 3. Seeded identities ("marked bills")
- Fake customers whose email/phone you control; any message to them proves the data was stolen and is being used.
- Catches breaches whose break-in was never seen. Pairs with 1 and 2.

## Offensive / active defense (legal line matters)

Spectrum from safe to illegal: deception → tarpits → beacons → attribution → **hack-back (illegal almost everywhere)**.
Hack-back is out: violates the US Computer Fraud and Abuse Act and equivalents; attackers route through innocent victims (misattribution); escalation risk against criminal/nation-state actors.

Legal "offense" = honeypots that turn the attacker's own effort against them:
- Waste their time/money with convincing fakes + tarpits — wrecks the economics for money-driven attackers.
- Learn their tools and methods by watching.
- Make them doubt everything: if they know decoys exist, every stolen credential might be a trap, so they slow down or leave. Attacking their confidence, not their computers.
- Feed the clean-out: what you learn tells you what to block everywhere else.

### 4. Vulnerability radar (novel offensive angle)
- When a big vulnerability is announced, attackers mass-scan the whole internet within hours.
- Stand up a system that looks vulnerable to exactly that flaw → catch those scanners immediately, learn who's active and what they do "inside," while they waste effort on a fake.
- Legal: your system, you're only watching. Early-warning radar built from the attacker's own eagerness.
- Pairs with ideas 1 (query-shape) and 2 (decoys).

## Strategy patterns (sports → security)

Standard/mature: zones→segmentation, goalkeeper→backups, scouting→threat intel, film→tabletop drills.
Underused: pressing→hostile-to-automation tarpits; offside trap→tripwire triggered by the smart move (idea #4 is one); concede the low-value shot→defend the few things that matter, not everything.

### 5. Deception funnel ("force them to their weak foot")
- Upgrade scattered decoys into a designed path: heavily watch the real doors (admin panel, API), leave the decoy door slightly easier, attackers walk into the monitored lane on their own.
- You don't block them, you choose where they go. Coherent product story, not just a feature. Rarely sold to small teams.

### 6. Response coach ("call the play")  [BUILT — see response.py, `ff respond`]
- Turn a detection into a plain next step ("this key was used from an unknown place — here's how to kill it").
- Not novel technically, but it's the gap that makes every other idea usable for a small business. Detection without a response plan is just anxiety.
- BUILT: response.advice(kind, attribution) maps each alert kind to a prioritized plan (severity + meaning + numbered steps with ready-to-run commands) filled from the captured attribution; role names/addresses are quoted/escaped as SQL identifiers/literals and attacker free-text (app name, raw query) is never interpolated into a command. Surfaced three ways: a one-line headline under each live alert, a structured `response` object in the webhook JSON, and `ff respond` (a read-only briefing over the alert log, most urgent first). Covered by test_response.py (pure + live).

### 7. Movement + quarantine (shape-shifting defense)
This is moving target defense (MTD) — a real field. Your mattress→safe→different-safe analogy = MTD.
Pieces already ubiquitous: ASLR (memory layout randomization — most deployed MTD on earth), credential rotation, rotating cloud infra.
Ambitious "shuffle everything" version is enterprise-only, Gartner-tracked, STALLED — same reason as deception: needs an expert to configure. That's the opening.

The refinement that makes it strong (user's insight): don't just move the money — move to a FRESH CLEAN ROOM
that requires proving yourself again to enter; anything that can't re-prove is STRANDED in the old room, which you then destroy.
This is the immutable/ephemeral-infrastructure principle (don't patch a compromised server, rebuild clean) + a honeypot twist.

What it strands (that plain rotation does NOT):
- Implanted backdoors / web shells — live in the old environment's state, can't follow to a fresh build.
- Injected / memory-resident processes — gone when old room is destroyed.
- Persistence (scheduled tasks, modified configs, planted keys) — left behind.
- BONUS: the stranded attacker is now cut off AND observable in an isolated room they think is live → free honeypot.

THE HARD LIMIT (keep next to the strength): the move only strands what can't RE-PROVE itself.
- Re-entry requires the SAME stolen credential → attacker re-authenticates and follows (stranded their implant, not them).
- Re-entry requires a FRESH live proof they can't replay (passkey tap, human present, factor tied to real user's device) → static-credential thief is also stranded.
- No shuffle beats "attacker is indistinguishable from the real user" (fully owns their device). That's why deception must sit underneath to catch the one who followed.

### The layered architecture (what turns 1–7 into one product)
1. Movement + quarantine (#7): rebuild clean + require live re-proof → strands implants + static-credential thieves in a dead room.
2. Dead room → honeypot: whoever's stranded is cut off AND observable.
3. Deception underneath (#1,#2,#4): catches the attacker who successfully followed (the one movement can't strand).
Each layer catches what the one above misses. The "clean rebuild + live re-proof + old env becomes the trap" combo is unsold to the small-app market.

## Worth a later look
- Speed-of-light login check: browser times several regional servers; timings contradict a faked location or proxy. Novel, harder to build and prove.
- Two-person rule for small businesses: second approval before exporting customer data or deleting backups.

## Set aside
- Power-monitoring plug, EM/acoustic sensing: needs hardware.
- Clock/device fingerprinting: crowded (fraud-detection vendors).
- Ransomware entropy detection: already in antivirus products.
- Memory-safe hardware, formal verification, passkeys: not a one-person build or already handled by large vendors.

## Testing & liability

Reframe: you're selling a SMOKE DETECTOR, not a lock. It promises to NOTICE a breach, not stop one.
That reframe is most of the liability protection.

Liability (not legal advice — confirm with a lawyer):
- Detection tool doesn't promise to stop breaches, only to catch intruders who get past other defenses. Never promise the hard-to-guarantee thing.
- Security software ships with disclaimers because nothing is perfect — standard, solved problem.
- Three protections in order: (1) honest product that doesn't overpromise, (2) terms of service disclaiming warranties + capping liability to fees paid, (3) E&O / cyber insurance once there are real customers.
- Real liability comes from OVERPROMISING ("unbreachable", "never hacked"), not from a missed breach. Say "detects intruders who get past your other defenses."

Testing in layers (cheapest/most certain first):
1. Does the trap fire? DETERMINISTIC pass/fail — touch decoy, assert alert fired, repeat thousands of times automatically. Near-certainty because it's a tripwire, not probabilistic.
2. Does it stay quiet? False-positive test — run against real normal traffic for weeks, count false alarms. The make-or-break number (esp. query-shape). A tool that cries wolf gets uninstalled.
3. Do real attackers trip it? Adversarial — replay known attack tools/techniques; later hire a pentester (few $k) to attack a test deployment.
4. Does it hold up in the wild? Design-partner phase — free for a handful of friendly devs on real apps before selling. Source of testimonials + confidence.

The honest truth about "enough": never reach "no one can ever get through" — don't have to, was never the promise.
Sophisticated attacker replaying the app's exact queries beats query-shape (already known). Answer = document exactly
what it catches and what it doesn't. Honest limits = more trustworthy AND safer legally.

## Useful framing
- Detection after entry (ideas 1–3) works no matter how the attacker got in.
- Selling route: free tier for developers, or through agencies / IT providers; small businesses rarely buy before an incident.
