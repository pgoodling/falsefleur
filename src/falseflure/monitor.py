"""Detection primitives built on pg_stat_statements and pg_stat_user_tables.

Two signals, validated separately (see docs/validation):
  - decoy-table reads  (mechanism E: scan counters) -- deterministic tripwire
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
