"""Detection primitives built on pg_stat_statements and pg_stat_user_tables.

Two signals, validated separately (see docs/validation):
  - decoy reads        (per-event rows from the decoy's logging view, backed by
                        mechanism E: scan counters)  -- deterministic tripwire
  - new query shapes    (layer-2 monitor)           -- abnormal access to real data

Queries that touch falseflure's OWN objects are excluded so the monitor never
flags itself. information_schema / pg_catalog are NOT excluded, so attacker
schema-enumeration is still detectable.
"""

# falseflure-only objects the real app never references.
SELF_OBJECTS_RE = r"(pg_stat_statements|pg_stat_user_tables|falseflure_alerts|deceptor_alerts)"


def read_counter(cur, table):
    """Total reads (seq + index scans) of a table, or 0 if unseen."""
    cur.execute(
        "SELECT COALESCE(seq_scan,0)+COALESCE(idx_scan,0) "
        "FROM pg_stat_user_tables WHERE relname=%s",
        (table,),
    )
    row = cur.fetchone()
    return row[0] if row else 0


ALERTS_DDL = """CREATE TABLE IF NOT EXISTS falseflure_alerts(
    id serial PRIMARY KEY, fired_at timestamptz DEFAULT clock_timestamp(),
    kind text, detail text, source text)"""

# Attribution columns, added separately so pre-attribution installs upgrade in place.
# reported=false marks rows written by the decoy's logging function that 'check'
# has not yet surfaced.
ALERTS_UPGRADE = (
    "ALTER TABLE falseflure_alerts "
    "ADD COLUMN IF NOT EXISTS db_user text, "
    "ADD COLUMN IF NOT EXISTS db_role text, "
    "ADD COLUMN IF NOT EXISTS client_addr text, "
    "ADD COLUMN IF NOT EXISTS app_name text, "
    "ADD COLUMN IF NOT EXISTS reported boolean NOT NULL DEFAULT true"
)


def ensure_alerts_table(cur):
    cur.execute(ALERTS_DDL)
    cur.execute(ALERTS_UPGRADE)


def claim_decoy_reads(cur):
    """Atomically take the per-event decoy reads logged since the last call.

    Returns dicts with id, fired_at, detail, source, db_user, db_role,
    client_addr, app_name, oldest first.
    """
    cur.execute(
        "UPDATE falseflure_alerts SET reported = true "
        "WHERE kind = 'DECOY_READ' AND NOT reported "
        "RETURNING id, fired_at, detail, source, db_user, db_role, client_addr, app_name"
    )
    cols = ("id", "fired_at", "detail", "source", "db_user", "db_role", "client_addr", "app_name")
    return sorted((dict(zip(cols, r)) for r in cur.fetchall()), key=lambda e: e["id"])


def reconcile_counter(baseline, current, pending, n_events):
    """Split scan-counter movement into reads the logging view already attributed
    and reads that bypassed it.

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
        cur.execute("SELECT 1 FROM pg_stat_statements LIMIT 1")
        return True
    except Exception:  # noqa: BLE001
        return False


def learn_shapes(cur):
    """Set of normalized query shapes currently seen, excluding falseflure's own."""
    cur.execute(
        "SELECT DISTINCT queryid FROM pg_stat_statements "
        "WHERE queryid IS NOT NULL AND query !~* %s",
        (SELF_OBJECTS_RE,),
    )
    return [int(x[0]) for x in cur.fetchall()]


def shape_texts(cur, ids):
    """Short query text for a set of queryids, for human-readable alerts."""
    if not ids:
        return []
    cur.execute(
        "SELECT queryid, left(query, 90) FROM pg_stat_statements WHERE queryid = ANY(%s)",
        (list(ids),),
    )
    return cur.fetchall()
