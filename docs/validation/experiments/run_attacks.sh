#!/usr/bin/env bash
# Corrected attacker detection: use before/after distinct-shape delta (reliable),
# not substring matching. new-shape delta >0 = the attack query is a shape the app never issued = FIRE.
set -u
C=qshape_test_pg
APP_OID=16416
ADM="docker exec -i $C psql -U postgres -d app -At"
APP="docker exec -i $C psql -U app_user -d app -At"
HERE="$(cd "$(dirname "$0")" && pwd)"

reset()  { $ADM -c "SELECT pg_stat_statements_reset();" >/dev/null; }
shapes() { $ADM -c "SELECT count(DISTINCT queryid) FROM pg_stat_statements WHERE userid=$APP_OID;"; }

echo "Rebuilding a clean normal baseline (3000 queries)..."
reset
bash "$HERE/gen_normal.sh" 3000 | $APP >/dev/null 2>&1
BASE=$(shapes)
echo "baseline shapes: $BASE"
echo ""
echo "ATTACK                                          result"
echo "---------------------------------------------------------------"
atk() {
  local label="$1"; shift
  local before; before=$(shapes)
  echo "$1" | $APP >/dev/null 2>&1
  local after; after=$(shapes)
  if [ "$after" -gt "$before" ]; then printf "  %-44s FIRE (new shape)\n" "$label"
  else printf "  %-44s ---- (matched a known shape)\n" "$label"; fi
}
atk "SQLi: OR 1=1 tautology"          "SELECT * FROM customers WHERE email = 'x' OR 1=1;"
atk "UNION: read pg_shadow (creds)"   "SELECT id,email,plan FROM customers UNION SELECT usename,passwd,'x' FROM pg_shadow;"
atk "Schema enumeration"              "SELECT table_name FROM information_schema.tables;"
atk "Catalog snoop: list roles"       "SELECT rolname FROM pg_catalog.pg_roles;"
atk "Bulk dump, no WHERE"             "SELECT * FROM customers;"
atk "Exfil join (customers+sessions)" "SELECT c.email, s.token FROM customers c JOIN sessions s ON s.customer_id=c.id;"
atk "Fingerprint: version()"          "SELECT version();"
atk "Boolean-blind SQLi probe"        "SELECT * FROM customers WHERE id = 1 AND substr(current_setting('is_superuser'),1,1)='o';"
echo ""
echo "Control: a NORMAL query the app does issue (must be '----', i.e. NOT a false alarm):"
atk "normal: customer by id"          "SELECT * FROM customers WHERE id = 42;"