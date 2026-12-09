"""Decoy construction: build a decoy that mimics the protected table's shape,
seeded with plausible fake rows (and a decoy credential when a key-like column
exists).

The decoy is three objects, so that every read carries attribution:

  public.<lure>        VIEW -- the lure. A natural-looking name chosen at random
                       per install (e.g. users_backup). Readable by anyone.
  <schema>.r_<hex>()   FUNCTION (SECURITY DEFINER) -- logs who/where/when into
                       <schema>.alerts and the server log, then returns the rows.
  <schema>.d_<hex>     TABLE -- the fake rows. In a schema no other role is
                       granted, so non-owners must go through the lure. Its scan
                       counter backs the lure: a read with no logged event still
                       fires, just without attribution.

Nothing here contains the word "decoy" or a fixed name: an attacker must not be
able to tell the lure from a real table by its name or its contents.
"""
import datetime
import secrets
import uuid
from decimal import Decimal

from psycopg import sql

from . import monitor

_rng = secrets.SystemRandom()

FIRST_NAMES = ["Maria", "James", "Priya", "Daniel", "Sofia", "Marcus", "Hannah", "Omar",
               "Elena", "Victor", "Grace", "Tomas", "Aisha", "Peter", "Laura", "Kenji"]
LAST_NAMES = ["Hartley", "Okafor", "Lindqvist", "Moreno", "Castellano", "Whitfield", "Nakamura",
              "Brandt", "Achterberg", "Sullivan", "Petrova", "Delgado", "Hughes", "Farouk"]
STREETS = ["Maple Ave", "Harbor Rd", "Cedar St", "Mill Lane", "Union Blvd", "Orchard Way"]
# Reserved TLD: mail to a decoy address can never reach a real mailbox.
EMAIL_DOMAIN = "corp-mail.example"

# Column types the decoy reproduces as-is; anything else becomes text.
NATIVE_TYPES = {
    "integer", "bigint", "smallint", "numeric", "boolean", "uuid", "date",
    "timestamp with time zone", "timestamp without time zone",
}
_ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
LURE_PATTERNS = ["{t}_backup", "{t}_archive", "{t}_old", "{t}_export", "{t}_legacy", "legacy_{t}",
                 "{t}_bak", "{t}_import", "{t}_staging", "{t}_snapshot", "old_{t}", "{t}_v1",
                 "{t}_migrated", "{t}_copy"]


def _chars(n, alphabet=_ALNUM):
    return "".join(_rng.choice(alphabet) for _ in range(n))


def _is_key_column(col):
    lc = col.lower()
    return "api_key" in lc or "apikey" in lc


def decoy_column_type(dtype):
    return dtype if dtype in NATIVE_TYPES else "text"


def new_persona(i):
    """Per-row identity so a row's name, email and username agree."""
    return {"first": _rng.choice(FIRST_NAMES), "last": _rng.choice(LAST_NAMES), "n": i}


def fake_value(col, dtype, persona, id_base=0):
    """A plausible value for one column, as a Python object of the decoy column's type."""
    lc = col.lower()
    first, last, i = persona["first"], persona["last"], persona["n"]

    if dtype == "uuid":
        return uuid.uuid4()
    if dtype == "boolean":
        return True if ("admin" in lc or "active" in lc or "verified" in lc) else _rng.random() < 0.5
    if dtype in ("integer", "bigint", "smallint"):
        if lc == "id":
            return id_base + i
        return _rng.randint(1, 900) if (lc.endswith("_id") or dtype == "smallint") else _rng.randint(100, 250000)
    if dtype == "numeric":
        return Decimal(_rng.randint(1000, 9999999)) / 100
    if dtype in ("timestamp with time zone", "timestamp without time zone", "date"):
        when = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(
            days=_rng.randint(20, 900), seconds=_rng.randint(0, 86399)
        )
        if dtype == "date":
            return when.date()
        return when if dtype.endswith("with time zone") else when.replace(tzinfo=None)

    # text-typed columns
    if "email" in lc:
        return f"{first}.{last}@{EMAIL_DOMAIN}".lower()
    if _is_key_column(col):
        return "sk_live_" + _chars(24)
    if "hash" in lc:
        return "$2b$12$" + _chars(53, _ALNUM + "./")
    if "password" in lc or "passwd" in lc or "pwd" in lc or "secret" in lc:
        return _chars(14)
    if "token" in lc:
        return secrets.token_hex(20)
    if "name" in lc:
        if "first" in lc:
            return first
        if "last" in lc or "surname" in lc:
            return last
        if "user" in lc or "login" in lc:
            return (first[0] + last).lower()
        return f"{first} {last}"
    if "phone" in lc:
        return f"+1-555-01{_rng.randint(0, 99):02d}"  # 555-01xx is reserved for fiction
    if "address" in lc:
        return f"{_rng.randint(10, 990)} {_rng.choice(STREETS)}"
    if "role" in lc:
        return "admin"
    if "status" in lc:
        return "active"
    if lc == "id" or lc.endswith("_id"):
        return str(id_base + i)
    return secrets.token_hex(6)


def choose_lure_name(cur, protected_table):
    """A natural-looking, unused relation name in public, picked at random."""
    candidates = [p.format(t=protected_table)[:63] for p in LURE_PATTERNS]
    cur.execute(
        "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = 'public' AND c.relname = ANY(%s::text[])",
        (candidates,),
    )
    taken = {r[0] for r in cur.fetchall()}
    free = [c for c in candidates if c not in taken]
    if free:
        return _rng.choice(free)
    return f"{protected_table[:54]}_{_rng.randint(2019, 2024)}_{_chars(3, '0123456789')}"


def drop_decoys(cur, schema):
    """Remove every decoy falsefleur has installed, whatever it was named.

    Dropping a logging function with CASCADE takes its lure view with it, so no
    record of past lure names is needed. Clears the install's own schema, the
    legacy fixed-name schema, and the public `_decoy_<t>...` layout of the first
    release. Never touches the `alerts` table.
    """
    # LEGACY-COMPAT: monitor.LEGACY_SCHEMA and the `_decoy_%` LIKE patterns below
    # match objects created by earlier installs (the first release's public
    # `_decoy_<t>...` layout and its fixed-name schema). Keep them verbatim -- do
    # NOT rename to falsefleur_* -- or cleanup/upgrade stops finding old installs.
    schemas = [schema, monitor.LEGACY_SCHEMA]
    cur.execute(
        "SELECT p.oid::regprocedure::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
        "WHERE n.nspname = ANY(%s) "
        "   OR (n.nspname = 'public' AND p.proname LIKE '\\_decoy\\_%%\\_read' ESCAPE '\\')",
        (schemas,),
    )
    for (signature,) in cur.fetchall():
        cur.execute(sql.SQL("DROP FUNCTION IF EXISTS {} CASCADE").format(sql.SQL(signature)))
    cur.execute(
        "SELECT n.nspname, c.relname, c.relkind FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE (n.nspname = ANY(%s) AND c.relkind = 'r' AND c.relname <> 'alerts') "
        "   OR (n.nspname = 'public' AND c.relkind IN ('r', 'v') AND c.relname LIKE '\\_decoy\\_%%' ESCAPE '\\')",
        (schemas,),
    )
    for sch, name, kind in cur.fetchall():
        what = sql.SQL("VIEW") if kind == "v" else sql.SQL("TABLE")
        cur.execute(sql.SQL("DROP {} IF EXISTS {}.{} CASCADE").format(
            what, sql.Identifier(sch), sql.Identifier(name)))


def create_decoy(cur, schema, protected_table, coltypes, n_rows=12):
    """Create the lure/function/data-table trio and seed n_rows fake rows.

    Returns {"lure", "data", "fn", "keys", "rows"}.

    IMPORTANT: we never SELECT the decoy here. Reading it would log an event and
    move the scan counter, i.e. a false DECOY_READ on the first check. Decoy
    credentials are collected from the values as they are generated.
    """
    lure = choose_lure_name(cur, protected_table)
    suffix = secrets.token_hex(4)
    data, func = f"d_{suffix}", f"r_{suffix}"
    v = sql.Identifier("public", lure)
    d = sql.Identifier(schema, data)
    f = sql.Identifier(schema, func)
    alerts = sql.Identifier(schema, "alerts")

    coldefs = sql.SQL(", ").join(
        sql.SQL("{} {}").format(sql.Identifier(col), sql.SQL(decoy_column_type(dt)))  # type is whitelisted
        for col, dt in coltypes
    )
    cur.execute(sql.SQL("CREATE TABLE {} ({})").format(d, coldefs))

    # Only the owner (and so the SECURITY DEFINER function) reads the data table.
    # The schema already blocks other roles; revoke explicit grants too, since
    # managed platforms add default grants to named roles.
    cur.execute(sql.SQL("REVOKE ALL ON {} FROM PUBLIC").format(d))
    cur.execute(
        "SELECT DISTINCT grantee FROM information_schema.table_privileges "
        "WHERE table_schema = %s AND table_name = %s AND grantee NOT IN (current_user, 'PUBLIC')",
        (schema, data),
    )
    for (grantee,) in cur.fetchall():
        cur.execute(sql.SQL("REVOKE ALL ON {} FROM {}").format(d, sql.Identifier(grantee)))

    decoy_keys = []
    id_base = _rng.randint(1000, 30000)
    placeholders = sql.SQL(", ").join([sql.Placeholder()] * len(coltypes))
    for i in range(1, n_rows + 1):
        persona = new_persona(i)
        vals = []
        for col, dt in coltypes:
            val = fake_value(col, decoy_column_type(dt), persona, id_base)
            if _is_key_column(col) and isinstance(val, str):
                decoy_keys.append(val)
            vals.append(val)
        cur.execute(sql.SQL("INSERT INTO {} VALUES ({})").format(d, placeholders), vals)

    # The logging function.
    #  - session_user, not current_user: inside SECURITY DEFINER current_user is the owner.
    #  - RAISE LOG first: the server log is not transactional, so attribution
    #    survives a rolled-back or read-only transaction (where the INSERT cannot).
    #    LOG-level messages are not sent to the client by default. The log tag is
    #    the install's schema name, so no fixed product string lands in the log.
    #  - the INSERT is wrapped so a read-only transaction still gets its rows, with
    #    no error to tip off the reader; the scan counter still catches that read.
    #  - the cap bounds what a read-flood can write between two checks.
    cur.execute(
        sql.SQL(
            """
            CREATE FUNCTION {f}() RETURNS SETOF {d}
            LANGUAGE plpgsql VOLATILE SECURITY DEFINER
            SET search_path = pg_catalog, pg_temp
            AS $ff$
            DECLARE
              v_role text := nullif(current_setting('role', true), 'none');
              v_addr text := host(inet_client_addr());
              v_app  text := nullif(current_setting('application_name', true), '');
              v_src  text;
            BEGIN
              v_src := concat_ws(' ', 'user=' || session_user, 'role=' || v_role,
                                      'addr=' || coalesce(v_addr, 'local-socket'), 'app=' || v_app);
              RAISE LOG '% : % (%)', {tag}, {detail}, v_src;
              BEGIN
                IF NOT EXISTS (SELECT 1 FROM {alerts} WHERE NOT reported OFFSET {cap}) THEN
                  INSERT INTO {alerts}
                         (kind, detail, source, db_user, db_role, client_addr, app_name, reported)
                  VALUES ('DECOY_READ', {detail}, v_src, session_user, v_role, v_addr, v_app, false);
                END IF;
              EXCEPTION WHEN OTHERS THEN
                NULL;
              END;
              RETURN QUERY SELECT * FROM {d};
            END
            $ff$
            """
        ).format(f=f, d=d, alerts=alerts, detail=sql.Literal(f"decoy '{lure}' was read"),
                 tag=sql.Literal(schema), cap=sql.Literal(max(monitor.ALERT_CAP - 1, 0)))
    )
    cur.execute(sql.SQL("GRANT EXECUTE ON FUNCTION {}() TO PUBLIC").format(f))
    cur.execute(sql.SQL("CREATE VIEW {} AS SELECT * FROM {}()").format(v, f))
    # The lure must be reachable by whoever is snooping; it only holds fake data.
    cur.execute(sql.SQL("GRANT SELECT ON {} TO PUBLIC").format(v))
    return {"lure": lure, "data": data, "fn": func, "keys": decoy_keys, "rows": n_rows}
