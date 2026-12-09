"""Detection primitives built on falsefleur's own alert log, pg_stat_user_tables
and pg_stat_statements.

Signals, validated separately (see docs/validation):
  - decoy reads      (per-event rows from the decoy's logging view, backed by
                      mechanism E: scan counters)  -- deterministic tripwire
  - new query shapes (layer-2 monitor)             -- abnormal access to real data
  - tampering        (decoy objects or alert rows removed/altered)

Everything falsefleur owns except the lure itself lives in one schema whose name
is chosen at random per install (see resolve_schema) -- never the product name,
so an attacker enumerating pg_namespace cannot tell the tool is present or which
view is the lure. The name is kept in the state file; `check` reads it from there.

How the shape monitor avoids flagging itself: every statement `check` sends is a
constant or builder below, and `init` runs each of them once before learning the
baseline, so they are part of it. Nothing is excluded by matching query text -- a
text match is something an attacker can add to their own query (e.g. in a comment)
to hide it.
"""
import hashlib
import re
import secrets

from psycopg import sql

# Fixed name used before schema randomization; still recognized and adopted.
# LEGACY-COMPAT: this literal matches a schema created by earlier installs (back
# when the product was named "falseflure"). It MUST stay "falseflure" verbatim so
# the adopt/upgrade path keeps finding those installs -- do NOT rename it.
LEGACY_SCHEMA = "falseflure"

# Unreported per-event rows the logging function will hold before it stops
# inserting. Bounds what a read-flood can write between two checks; reads past
# the cap are still counted by the scan counter.
ALERT_CAP = 1000


def new_schema_name():
    """A random, innocuous schema name. Looks like an internal/bookkeeping schema,
    never contains the product name, and never collides across installs."""
    return "_" + secrets.token_hex(6)


def resolve_schema(cur, previous=None):
    """The schema this install uses: the one already in state if it still exists,
    else an existing managed schema (adopted), else a fresh random name."""
    if previous and _schema_exists(cur, previous):
        return previous
    return find_managed_schema(cur) or new_schema_name()


def _schema_exists(cur, name):
    cur.execute("SELECT 1 FROM pg_namespace WHERE nspname = %s", (name,))
    return cur.fetchone() is not None


def find_managed_schema(cur):
    """An already-installed falsefleur schema, found by structure rather than by a
    fixed name: a schema holding an `alerts` table with our `reported` column.
    Falls back to the legacy fixed name. Returns None if nothing is installed."""
    cur.execute(
        """
        SELECT n.nspname
        FROM pg_namespace n
        JOIN pg_class c ON c.relnamespace = n.oid AND c.relname = 'alerts' AND c.relkind = 'r'
        JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'reported' AND NOT a.attisdropped
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
        ORDER BY (n.nspname = %s) DESC
        LIMIT 1
        """,
        (LEGACY_SCHEMA,),
    )
    row = cur.fetchone()
    if row:
        return row[0]
    return LEGACY_SCHEMA if _schema_exists(cur, LEGACY_SCHEMA) else None


# ---- schema-qualified identifiers ----

def alerts_ident(schema):
    return sql.Identifier(schema, "alerts")


# ---- install / upgrade ----

def ensure_install(cur, schema):
    """Create (or upgrade to) the given schema and its alert log, granted to nobody."""
    ident = sql.Identifier(schema)
    cur.execute(sql.SQL("CREATE SCHEMA IF NOT EXISTS {}").format(ident))
    cur.execute(sql.SQL("REVOKE ALL ON SCHEMA {} FROM PUBLIC").format(ident))
    # Adopt the first release's log, which lived at public.falseflure_alerts.
    # LEGACY-COMPAT: "falseflure_alerts" is the object name earlier installs
    # created; keep it verbatim (do NOT rename to falsefleur_*) or the migration
    # stops finding and adopting those tables.
    cur.execute("SELECT to_regclass('public.falseflure_alerts') IS NOT NULL")
    if cur.fetchone()[0] and not _alerts_exists(cur, schema):
        cur.execute(sql.SQL("ALTER TABLE public.falseflure_alerts SET SCHEMA {}").format(ident))
        cur.execute(sql.SQL("ALTER TABLE {}.falseflure_alerts RENAME TO alerts").format(ident))
    alerts = alerts_ident(schema)
    cur.execute(sql.SQL(
        "CREATE TABLE IF NOT EXISTS {} ("
        "id bigserial PRIMARY KEY, fired_at timestamptz DEFAULT clock_timestamp(), "
        "kind text, detail text, source text, "
        "db_user text, db_role text, client_addr text, app_name text, "
        "reported boolean NOT NULL DEFAULT true)").format(alerts))
    cur.execute(sql.SQL(
        "ALTER TABLE {} "
        "ADD COLUMN IF NOT EXISTS db_user text, ADD COLUMN IF NOT EXISTS db_role text, "
        "ADD COLUMN IF NOT EXISTS client_addr text, ADD COLUMN IF NOT EXISTS app_name text, "
        "ADD COLUMN IF NOT EXISTS reported boolean NOT NULL DEFAULT true").format(alerts))
    cur.execute(sql.SQL(
        "CREATE INDEX IF NOT EXISTS alerts_unreported ON {} (id) WHERE NOT reported").format(alerts))
    cur.execute(sql.SQL("REVOKE ALL ON {} FROM PUBLIC").format(alerts))


def _alerts_exists(cur, schema):
    cur.execute("SELECT to_regclass(format('%%I.%%I', %s::text, 'alerts')) IS NOT NULL", (schema,))
    return cur.fetchone()[0]


# ---- alert log ----

def record(cur, schema, kind, detail, source=""):
    cur.execute(sql.SQL("INSERT INTO {} (kind, detail, source) VALUES (%s, %s, %s)").format(
        alerts_ident(schema)), (kind, detail, source))


def alert_stats(cur, schema):
    """(row count, highest id) of the alert log."""
    cur.execute(sql.SQL("SELECT count(*), COALESCE(max(id), 0) FROM {}").format(alerts_ident(schema)))
    return tuple(cur.fetchone())


_ALERT_COLS = ("id", "fired_at", "kind", "detail", "source",
               "db_user", "db_role", "client_addr", "app_name")


def recent_alerts(cur, schema, limit=20):
    """The most recent alerts (excluding INIT), newest first, as dicts.

    Each dict carries the attribution columns, so the response coach can fill its
    commands from a logged alert exactly as it does from a live one.
    """
    cur.execute(sql.SQL(
        "SELECT id, fired_at, kind, detail, source, db_user, db_role, client_addr, app_name "
        "FROM {} WHERE kind <> 'INIT' ORDER BY id DESC LIMIT %s").format(alerts_ident(schema)),
        (limit,))
    return [dict(zip(_ALERT_COLS, r)) for r in cur.fetchall()]


def claim_decoy_reads(cur, schema):
    """Atomically take the per-event decoy reads logged since the last call.

    Returns dicts with id, fired_at, detail, source, db_user, db_role,
    client_addr, app_name, oldest first.
    """
    cur.execute(sql.SQL(
        "UPDATE {} SET reported = true WHERE kind = 'DECOY_READ' AND NOT reported "
        "RETURNING id, fired_at, detail, source, db_user, db_role, client_addr, app_name"
    ).format(alerts_ident(schema)))
    cols = ("id", "fired_at", "detail", "source", "db_user", "db_role", "client_addr", "app_name")
    return sorted((dict(zip(cols, r)) for r in cur.fetchall()), key=lambda e: e["id"])


# ---- integrity / tamper detection ----

def integrity(cur, schema, lure, data, func):
    """(alerts_table_exists, lure_exists, data_exists, [view_md5, function_signature])."""
    cur.execute(
        """
        SELECT to_regclass(format('%%I.%%I', %s::text, 'alerts')) IS NOT NULL,
               to_regclass(format('%%I.%%I', 'public', %s::text)) IS NOT NULL,
               to_regclass(format('%%I.%%I', %s::text, %s::text)) IS NOT NULL,
               (SELECT md5(pg_get_viewdef(c.oid))
                  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname = 'public' AND c.relname = %s::text AND c.relkind = 'v'),
               (SELECT md5(p.prosrc) || ':' || p.prosecdef::text
                  FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                 WHERE n.nspname = %s::text AND p.proname = %s::text)
        """,
        (schema, lure, schema, data, lure, schema, func),
    )
    alerts_ok, lure_ok, data_ok, view_md5, fn_sig = cur.fetchone()
    return alerts_ok, lure_ok, data_ok, [view_md5, fn_sig]


def integrity_problems(cur, state):
    """What has been removed or altered since init. Returns (problems, alerts_table_exists)."""
    schema = state["schema"]
    alerts_ok, lure_ok, data_ok, fingerprint = integrity(
        cur, schema, state["decoy_table"], state["decoy_data_table"], state["decoy_fn"]
    )
    problems = []
    if not alerts_ok:
        problems.append("the alert log is missing")
    if not lure_ok:
        problems.append(f"decoy '{state['decoy_table']}' is missing")
    if not data_ok:
        problems.append("the decoy data table is missing")
    if lure_ok and fingerprint != state.get("decoy_fingerprint"):
        problems.append(f"decoy '{state['decoy_table']}' or its logging function was altered")
    if alerts_ok:
        count, max_id = alert_stats(cur, schema)
        if count < state.get("alerts_count", 0) or max_id < state.get("alerts_max_id", 0):
            problems.append(f"alert rows were deleted ({state.get('alerts_count', 0)} -> {count} rows)")
    return problems, alerts_ok


# ---- mechanism E: scan counters ----

def read_counter(cur, table, schema):
    """Total reads (seq + index scans) of a table, or 0 if unseen."""
    cur.execute(
        "SELECT COALESCE(seq_scan,0)+COALESCE(idx_scan,0) FROM pg_stat_user_tables "
        "WHERE schemaname = %s::text AND relname = %s::text",
        (schema, table),
    )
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


# ---- layer 2: query-shape monitor (pg_stat_statements; schema-independent) ----

_THIS_DB = "dbid = (SELECT oid FROM pg_database WHERE datname = current_database())"


def pgss_available(cur):
    try:
        cur.execute("SELECT 1 FROM pg_stat_statements LIMIT 1")
        return True
    except Exception:  # noqa: BLE001
        return False


# The normalization layer (the moat). pg_stat_statements already replaces literals
# with $1,$2,... but on PG16 it still emits a DISTINCT queryid for two structural
# variations that real ORMs produce constantly, so the raw-queryid baseline never
# saturates and the monitor cries wolf. We fold both into one canonical shape:
#
#   1. Variable-length IN-lists:  WHERE id IN ($1,$2)  vs  IN ($1,$2,$3)
#      -> a new shape for every list length an app happens to use.
#   2. App-chosen ORDER BY columns:  ORDER BY name  vs  ORDER BY created_at DESC
#      -> a new shape per sort column/direction.
#
# Bump SHAPE_SCHEME whenever normalize_query changes; `check` then re-calibrates the
# stored baseline instead of alerting on every shape under the new scheme.
SHAPE_SCHEME = 2

_IN_LIST = re.compile(r"\bIN\s*\(\s*\$\d+(?:\s*,\s*\$\d+)*\s*\)", re.IGNORECASE)
_PLACEHOLDER = re.compile(r"\$\d+")
_ORDER_BY = re.compile(
    r"\bORDER\s+BY\s+.+?"
    r"(?=\s+(?:LIMIT|OFFSET|FETCH|FOR|UNION|INTERSECT|EXCEPT)\b|\s*;|\s*$)",
    re.IGNORECASE | re.DOTALL,
)


def normalize_query(text):
    """Canonical shape of a (pg_stat_statements-parameterized) query.

    Collapses variable-length IN-lists and the column/direction list of a
    (top-level) ORDER BY, so an ORM's normal traffic folds to a tight, saturating
    baseline instead of a new shape per IN-list length or sort column. Everything
    else about the query is preserved, so a genuinely new access pattern (a bulk
    dump, a catalog probe, an injection tautology) still reads as a new shape.
    """
    t = " ".join((text or "").split())
    t = _IN_LIST.sub("IN (...)", t)
    t = _ORDER_BY.sub("ORDER BY ...", t)
    # Canonicalize placeholder numbers. pg_stat_statements numbers $1,$2,... in
    # order, so folding a variable-length IN-list shifts every LATER placeholder
    # ($3 vs $4 after IN ($1,$2) vs IN ($1,$2,$3)); without this, a paginated
    # `... IN (...) LIMIT $n` would still vary. The number is redundant with the
    # placeholder's position in the (now-canonical) text.
    t = _PLACEHOLDER.sub("$?", t)
    return t


def shape_fingerprint(text):
    """Stable short id for a query's normalized shape."""
    return hashlib.sha1(normalize_query(text).encode("utf-8")).hexdigest()[:16]


def current_shapes(cur):
    """{fingerprint: readable normalized text} for each distinct shape in this db."""
    cur.execute(f"SELECT query FROM pg_stat_statements WHERE queryid IS NOT NULL AND {_THIS_DB}")
    shapes = {}
    for (q,) in cur.fetchall():
        shapes.setdefault(shape_fingerprint(q), normalize_query(q)[:200])
    return shapes


def credential_seen(cur, key_prefix):
    cur.execute(f"SELECT 1 FROM pg_stat_statements WHERE query LIKE %s::text AND {_THIS_DB} LIMIT 1",
                (f"%{key_prefix}%",))
    return cur.fetchone() is not None


def calibrate_shapes(cur):
    """Run the shape query (so it baselines itself) and return the baseline fingerprints.

    A statement only appears in pg_stat_statements after it finishes, so the shape
    query is run twice to include its own shape in the baseline.
    """
    credential_seen(cur, "calibration")
    current_shapes(cur)
    return list(current_shapes(cur))
