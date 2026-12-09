#!/usr/bin/env bash
# Layer 2 runner: saturation curve + false-positive rate + attacker detection.
set -u
C=qshape_test_pg
APP_OID=16416   # app_user
ADM="docker exec -i $C psql -U postgres -d app -At"
APP="docker exec -i $C psql -U app_user -d app -At"
HERE="$(cd "$(dirname "$0")" && pwd)"

# distinct normalized shapes issued BY app_user so far
shapes() { $ADM -c "SELECT count(DISTINCT queryid) FROM pg_stat_statements WHERE userid=$APP_OID;"; }
reset()  { $ADM -c "SELECT pg_stat_statements_reset();" >/dev/null; }

run_batch() { bash "$HERE/gen_normal.sh" "$1" | $APP >/dev/null 2>&1; }

echo "############### SATURATION CURVE ###############"
echo "How many distinct query SHAPES does normal traffic create as volume grows?"
echo "(14 templates in the app. If shapes flatten near ~14, the baseline is learnable.)"
reset
printf "%-14s | %-12s\n" "queries run" "distinct shapes"
echo "-------------------------------"
total=0
for batch in 50 150 300 500 1000 2000 5000; do
  run_batch "$batch"
  total=$((total+batch))
  printf "%-14s | %-12s\n" "$total" "$(shapes)"
done
LEARNED=$(shapes)
echo "-------------------------------"
echo "Learned baseline after $total queries: $LEARNED shapes"

# Snapshot the learned shape set
$ADM -c "DROP TABLE IF EXISTS learned_shapes;" >/dev/null
$ADM -c "CREATE TABLE learned_shapes AS SELECT DISTINCT queryid FROM pg_stat_statements WHERE userid=$APP_OID AND queryid IS NOT NULL;" >/dev/null
echo ""

echo "############### FALSE-POSITIVE TEST ###############"
echo "Run 5000 MORE normal queries. How many NEW shapes appear (= false alarms)?"
run_batch 5000
NEWFP=$($ADM -c "SELECT count(*) FROM (SELECT DISTINCT queryid FROM pg_stat_statements WHERE userid=$APP_OID AND queryid IS NOT NULL) s WHERE s.queryid NOT IN (SELECT queryid FROM learned_shapes);")
echo "NEW shapes from 5000 more normal queries: $NEWFP   (0 = zero false positives)"
echo ""

echo "############### KNOWN-GOTCHA PROBES ###############"
echo "These are the traps that could make the monitor cry wolf. Test empirically on PG16."
# refresh learned set to include everything normal so far
$ADM -c "DROP TABLE IF EXISTS learned_shapes;" >/dev/null
$ADM -c "CREATE TABLE learned_shapes AS SELECT DISTINCT queryid FROM pg_stat_statements WHERE userid=$APP_OID AND queryid IS NOT NULL;" >/dev/null

probe() { # label ; sql ; expect(new shapes >0 => STRUCTURAL/trap, 0 => normalized/safe)
  local label="$1"; shift
  local before; before=$($ADM -c "SELECT count(DISTINCT queryid) FROM pg_stat_statements WHERE userid=$APP_OID;")
  echo "$1" | $APP >/dev/null 2>&1
  local after; after=$($ADM -c "SELECT count(DISTINCT queryid) FROM pg_stat_statements WHERE userid=$APP_OID;")
  local delta=$((after - before))
  printf "  %-52s new-shapes=%s\n" "$label" "$delta"
}
echo "-- IN-list of length 3 then 7 (does list length change the shape?) --"
probe "IN (...) length 3" "SELECT * FROM customers WHERE id IN (1,2,3);"
probe "IN (...) length 7" "SELECT * FROM customers WHERE id IN (1,2,3,4,5,6,7);"
probe "IN (...) length 3 AGAIN (different values)" "SELECT * FROM customers WHERE id IN (9,8,7);"
echo "-- app-chosen ORDER BY column (structural variation) --"
probe "ORDER BY email" "SELECT id FROM customers ORDER BY email LIMIT 10;"
probe "ORDER BY created_at" "SELECT id FROM customers ORDER BY created_at LIMIT 10;"
echo ""

echo "############### ATTACKER DETECTION ###############"
echo "Do malicious queries produce shapes NOT in the learned baseline? (FIRE = new shape)"
# Use the learned_shapes captured just before the gotcha probes (reset to pure-normal baseline)
reset
run_batch 3000                       # re-establish clean normal baseline
$ADM -c "DROP TABLE IF EXISTS learned_shapes;" >/dev/null
$ADM -c "CREATE TABLE learned_shapes AS SELECT DISTINCT queryid FROM pg_stat_statements WHERE userid=$APP_OID AND queryid IS NOT NULL;" >/dev/null

attack() { # label ; sql
  local label="$1"; shift
  echo "$1" | $APP >/dev/null 2>&1
  local isnew; isnew=$($ADM -c "
    SELECT CASE WHEN count(*)=0 THEN 'FIRE (new shape)' ELSE '---- (known)' END
    FROM pg_stat_statements p
    WHERE p.userid=$APP_OID AND p.query ILIKE '%${2}%'
      AND p.queryid IN (SELECT queryid FROM learned_shapes);")
  printf "  %-46s %s\n" "$label" "$isnew"
}
attack "SQLi: OR 1=1 tautology"            "SELECT * FROM customers WHERE email = '' OR 1=1;--';"       "OR 1=1"
attack "UNION: read pg_authid (creds)"     "SELECT id,email,plan FROM customers UNION SELECT usename,passwd,'x' FROM pg_shadow;" "pg_shadow"
attack "Schema enumeration"                "SELECT table_name FROM information_schema.tables;"          "information_schema"
attack "Catalog snoop: list roles"         "SELECT rolname FROM pg_catalog.pg_roles;"                  "pg_roles"
attack "Bulk dump everything, no WHERE"    "SELECT * FROM customers;"                                  "FROM customers"
attack "Exfil join dump"                   "SELECT c.email, s.token FROM customers c JOIN sessions s ON s.customer_id=c.id;" "s.token"
attack "Stacked-ish: version/fingerprint"  "SELECT version();"                                         "version()"
echo ""
echo "(note: 'bulk dump no WHERE' may be KNOWN if the app ever legitimately dumps; see results writeup)"
