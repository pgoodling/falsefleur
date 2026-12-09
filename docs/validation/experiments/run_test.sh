#!/usr/bin/env bash
# Layer 1 runner: for each access path, run it then report whether mechanism C and/or E fired.
# All SQL runs inside the container via docker exec (no local driver needed).
set -u
C=decoy_test_pg
PSQL="docker exec -i $C psql -U postgres -d app -At"          # -At = no headers, unaligned
PSQL_READER="docker exec -i $C psql -U app_reader -d app -At" # attacker role
export PGPASSWORD=

DECOY_KEY='sk_live_DECOYTRAP000deadbeef'          # trap key living in the shared customers table
DECOY_ID=6                                         # the decoy row's id in customers

# --- helpers ---------------------------------------------------------------
alerts_count() { $PSQL -c "SELECT count(*) FROM decoy_alerts;"; }
scan_count()   { $PSQL -c "SELECT snapshot_reads('$1');"; }
reset_alerts() { $PSQL -c "TRUNCATE decoy_alerts;" >/dev/null; }

# Mechanism E check: did the scan counter for a table increase across the action?
# Returns FIRE or  .   (stats are shared-memory in PG16; tiny settle wait to be safe)
check_E() {
  local tbl="$1"; local before="$2"
  local after
  for _ in 1 2 3; do after=$(scan_count "$tbl"); [ "$after" -gt "$before" ] && break; sleep 0.3; done
  if [ "${after:-0}" -gt "$before" ]; then echo "FIRE"; else echo "----"; fi
}
# Mechanism C check: did an alert row get inserted?
check_C() { local before="$1"; local after; after=$(alerts_count); [ "$after" -gt "$before" ] && echo "FIRE" || echo "----"; }

row() { printf "%-48s | %-6s | %-6s\n" "$1" "$2" "$3"; }

echo "========================================================================"
echo " ACCESS-PATH GRID  (FIRE = detected,  ---- = silent)"
echo " Mechanism C = decoy credential used   |  Mechanism E = decoy TABLE read"
echo "========================================================================"
row "access path" "C" "E"
echo "------------------------------------------------------------------------"

# Each path: snapshot, run the attacker action, then check both mechanisms.
# We test C against the shared-table decoy key, E against the separate decoy table.

run_path() {
  local label="$1"; shift
  local sql="$1"; shift
  local tbl="${1:-decoy_customers}"
  reset_alerts
  local cA; cA=$(alerts_count)
  local eB; eB=$(scan_count "$tbl")
  echo "$sql" | $PSQL_READER >/dev/null 2>&1
  row "$label" "$(check_C "$cA")" "$(check_E "$tbl" "$eB")"
}

# 1. Full table dump of the DECOY table (attacker reading everything)
run_path "1. SELECT * FROM decoy_customers (full dump)" \
  "SELECT * FROM decoy_customers;" "decoy_customers"

# 2. Targeted read of the decoy table by id (forces index path)
run_path "2. SELECT ... WHERE id=1 on decoy_customers" \
  "SELECT * FROM decoy_customers WHERE id=1;" "decoy_customers"

# 3. Read only one column of the decoy table
run_path "3. SELECT email FROM decoy_customers" \
  "SELECT email FROM decoy_customers;" "decoy_customers"

# 4. Full dump of the SHARED customers table (reads real rows AND the decoy row)
#    This is the hard case: E on 'customers' can't tell decoy from real.
run_path "4. SELECT * FROM customers (shared tbl, incl decoy row)" \
  "SELECT * FROM customers;" "customers"

# 5. Targeted read of ONLY the decoy ROW in the shared table
run_path "5. SELECT * FROM customers WHERE id=${DECOY_ID} (decoy row only)" \
  "SELECT * FROM customers WHERE id=${DECOY_ID};" "customers"

# 6. Bulk COPY the decoy table out (exfiltration)
run_path "6. COPY decoy_customers TO STDOUT (exfil)" \
  "COPY decoy_customers TO STDOUT;" "decoy_customers"

# 7. Attacker STEALS the decoy key (reads it) but never uses it -- does anything fire?
run_path "7. Read decoy api_key from customers, never use it" \
  "SELECT api_key FROM customers WHERE id=${DECOY_ID};" "customers"

# 8. Attacker USES the stolen decoy key against the auth path (mechanism C's real trigger)
reset_alerts
cA=$(alerts_count)
eB=$(scan_count "customers")
echo "SELECT check_api_key('${DECOY_KEY}', 'attacker-conn');" | $PSQL_READER >/dev/null 2>&1
row "8. Present stolen decoy key to check_api_key()" "$(check_C "$cA")" "$(check_E "customers" "$eB")"

echo "------------------------------------------------------------------------"

# --- False-positive sanity: normal app traffic that must stay SILENT ---------
echo ""
echo " QUIET CHECK (these MUST stay silent -- any FIRE here is a false positive):"
echo "------------------------------------------------------------------------"
reset_alerts
# Normal app reads only REAL rows and uses a REAL key
cA=$(alerts_count)
echo "SELECT * FROM customers WHERE is_decoy=false;" | $PSQL_READER >/dev/null 2>&1
echo "SELECT check_api_key('sk_live_8f3a2b9c1d4e5f60', 'normal-app');" | $PSQL_READER >/dev/null 2>&1
row "normal: read real rows + use a real key" "$(check_C "$cA")" "n/a"

echo ""
echo " Alerts captured (source attribution):"
$PSQL -c "SELECT mechanism, detail, source FROM decoy_alerts;" 2>/dev/null
# Re-run path 8 so there's an alert to show attribution
echo "SELECT check_api_key('${DECOY_KEY}', 'attacker-conn-203.0.113.9');" | $PSQL_READER >/dev/null 2>&1
echo "--- after a trap hit ---"
$PSQL -c "SELECT mechanism, detail, source, fired_at FROM decoy_alerts;" 2>/dev/null
