"""Detection primitives built on falseflure's own alert log, pg_stat_user_tables
and pg_stat_statements.

Signals, validated separately (see docs/validation):
  - decoy reads      (per-event rows from the decoy's logging view, backed by
                      mechanism E: scan counters)  -- deterministic tripwire
  - new query shapes (layer-2 monitor)             -- abnormal access to real data
  - tampering        (decoy objects or alert rows removed/altered)

Everything falseflure owns except the lure itself lives in the `falseflure`
schema, which no other role is granted.

How the shape monitor avoids flagging itself: every statement `check` sends is a
constant below, and `init` runs each of them once before learning the baseline,
so they are part of it. Nothing is excluded by matching query text -- a text
match is something an attacker can add to their own query (e.g. in a comment)
to hide it.
"""
SCHEMA = "falseflure"

# Unreported per-event rows the logging function will hold before it stops
# inserting. Bounds what a read-flood can write between two checks; reads past
# the cap are still counted by the scan counter.
ALERT_CAP = 1000

ALERTS_DDL = """CREATE TABLE IF NOT EXISTS falseflure.alerts(
    id bigserial PRIMARY KEY, fired_at timestamptz DEFAULT clock_timestamp(),
    kind text, detail text, source text,
    db_user text, db_role text, client_addr text, app_name text,
    reported boolean NOT NULL DEFAULT true)"""

# Columns added after the first release, so older installs upgrade in place.
# reported=false marks rows written by the logging function that 'check' has not
# yet surfaced.
ALERTS_UPGRADE = (
    "ALTER TABLE falseflure.alerts "
    "ADD COLUMN IF NOT EXISTS db_user text, "
    "ADD COLUMN IF NOT EXISTS db_role text, "
    "ADD COLUMN IF NOT EXISTS client_addr text, "
    "ADD COLUMN IF NOT EXISTS app_name text, "
    "ADD COLUMN IF NOT EXISTS reported boolean NOT NULL DEFAULT true"
)

# ---- statements `check` sends (all calibrated into the baseline by `init`) ----

INTEGRITY_SQL = """
SELECT to_regclass('falseflure.alerts') IS NOT NULL,
       to_regclass(format('%%I.%%I', 'public', %s::text)) IS NOT NULL,
       to_regclass(format('%%I.%%I', 'falseflure', %s::text)) IS NOT NULL,
       (SELECT md5(pg_get_viewdef(c.oid))
          FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'public' AND c.relname = %s::text AND c.relkind = 'v'),
       (SELECT md5(p.prosrc) || ':' || p.prosecdef::text
          FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
         WHERE n.nspname = 'falseflure' AND p.proname = %s::text)
"""
ALERT_STATS_SQL = "SELECT count(*), COALESCE(max(id), 0) FROM falseflure.alerts"
CLAIM_SQL = (
    "UPDATE falseflure.alerts SET reported = true "
    "WHERE kind = 'DECOY_READ' AND NOT reported "
    "RETURNING id, fired_at, detail, source, db_user, db_role, client_addr, app_name"
)
READ_COUNTER_SQL = (
    "SELECT COALESCE(seq_scan,0)+COALESCE(idx_scan,0) "
    "FROM pg_stat_user_tables WHERE schemaname = %s::text AND relname = %s::text"
)
INSERT_ALERT_SQL = "INSERT INTO falseflure.alerts(kind, detail, source) VALUES (%s::text, %s::text, %s::text)"

_THIS_DB = "dbid = (SELECT oid FROM pg_database WHERE datname = current_database())"
PGSS_PROBE_SQL = "SELECT 1 FROM pg_stat_statements LIMIT 1"
LEARN_SQL = f"SELECT DISTINCT queryid FROM pg_stat_statements WHERE queryid IS NOT NULL AND {_THIS_DB}"
SHAPE_TEXTS_SQL = (
    "SELECT queryid, left(query, 90) FROM pg_stat_statements "
    f"WHERE queryid = ANY(%s::text::bigint[]) AND {_THIS_DB}"
)
CRED_SQL = f"SELECT 1 FROM pg_stat_statements WHERE query LIKE %s::text AND {_THIS_DB} LIMIT 1"


def ensure_install(cur):
    """Create (or upgrade to) the falseflure schema and its alert log."""
    cur.execute("CREATE SCHEMA IF NOT EXISTS falseflure")
    cur.execute("REVOKE ALL ON SCHEMA falseflure FROM PUBLIC")
    cur.execute("SELECT to_regclass('public.falseflure_alerts') IS NOT NULL, "
                "to_regclass('falseflure.alerts') IS NOT NULL")
    legacy, current = cur.fetchone()
    if legacy and not current:  # first release kept the log in public
        cur.execute("ALTER TABLE public.falseflure_alerts SET SCHEMA falseflure")
        cur.execute("ALTER TABLE falseflure.falseflure_alerts RENAME TO alerts")
    cur.execute(ALERTS_DDL)
    cur.execute(ALERTS_UPGRADE)
    cur.execute("CREATE INDEX IF NOT EXISTS alerts_unreported ON falseflure.alerts(id) WHERE NOT reported")
    cur.execute("REVOKE ALL ON falseflure.alerts FROM PUBLIC")


def record(cur, kind, detail, source=""):
    cur.execute(INSERT_ALERT_SQL, (kind, detail, source))


def alert_stats(cur):
    """(row count, highest id) of the alert log."""
    cur.execute(ALERT_STATS_SQL)
    return tuple(cur.fetchone())


def integrity(cur, lure, data, func):
    """(alerts_table_exists, lure_exists, data_exists, [view_md5, function_signature])."""
    cur.execute(INTEGRITY_SQL, (lure, data, lure, func))
    alerts_ok, lure_ok, data_ok, view_md5, fn_sig = cur.fetchone()
    return alerts_ok, lure_ok, data_ok, [view_md5, fn_sig]


def integrity_problems(cur, state):
    """What has been removed or altered since init. Returns (problems, alerts_table_exists)."""
    alerts_ok, lure_ok, data_ok, fingerprint = integrity(
        cur, state["decoy_table"], state["decoy_data_table"], state["decoy_fn"]
    )
    problems = []
    if not alerts_ok:
        problems.append("alert log falseflure.alerts is missing")
    if not lure_ok:
        problems.append(f"decoy '{state['decoy_table']}' is missing")
    if not data_ok:
        problems.append("decoy data table is missing")
    if lure_ok and fingerprint != state.get("decoy_fingerprint"):
        problems.append(f"decoy '{state['decoy_table']}' or its logging function was altered")
    if alerts_ok:
        count, max_id = alert_stats(cur)
        if count < state.get("alerts_count", 0) or max_id < state.get("alerts_max_id", 0):
            problems.append(
                f"alert rows were deleted ({state.get('alerts_count', 0)} -> {count} rows)"
            )
    return problems, alerts_ok


def claim_decoy_reads(cur):
    """Atomically take the per-event decoy reads logged since the last call.

    Returns dicts with id, fired_at, detail, source, db_user, db_role,
    client_addr, app_name, oldest first.
    """
    cur.execute(CLAIM_SQL)
    cols = ("id", "fired_at", "detail", "source", "db_user", "db_role", "client_addr", "app_name")
    return sorted((dict(zip(cols, r)) for r in cur.fetchall()), key=lambda e: e["id"])


def read_counter(cur, table, schema=SCHEMA):
    """Total reads (seq + index scans) of a table, or 0 if unseen."""
    cur.execute(READ_COUNTER_SQL, (schema, table))
    row = cur.fetchone()
    return row[0] if row else 0


def reconcile_counter(baseline, current, pending, n_events):
    """Split scan-counter movement into reads the logging view already attributed
    and reads it has no event for.

    Every attributed event also moves the data table's scan counter by one, but
    the counter can lag the event (stats flush) so the debt is carried in
    `pending` across checks. Returns (new_pending, unattributed_reads).
    """
    delta = current - baseline
    if delta < 0:  # stats were reset; nothing can be inferred from this interval
        return 0, 0
    pending += n_events
    covered = min(delta, pending)
    return pending - covered, delta - covered


def pgss_available(cur):
    try:
        cur.execute(PGSS_PROBE_SQL)
        return True
    except Exception:  # noqa: BLE001
        return False


def learn_shapes(cur):
    """Set of normalized query shapes seen in this database."""
    cur.execute(LEARN_SQL)
    return [int(x[0]) for x in cur.fetchall()]


def shape_texts(cur, ids):
    """Short query text per queryid, for human-readable alerts."""
    cur.execute(SHAPE_TEXTS_SQL, ("{" + ",".join(str(int(i)) for i in ids) + "}",))
    return list({qid: text for qid, text in cur.fetchall()}.items())


def credential_seen(cur, key_prefix):
    cur.execute(CRED_SQL, (f"%{key_prefix}%",))
    return cur.fetchone() is not None


def calibrate_shapes(cur):
    """Run the pg_stat_statements queries `check` uses, then learn the baseline.

    A statement only appears in pg_stat_statements after it finishes, so the
    learn query is run twice to include itself.
    """
    credential_seen(cur, "calibration")
    shape_texts(cur, [])
    learn_shapes(cur)
    return learn_shapes(cur)
