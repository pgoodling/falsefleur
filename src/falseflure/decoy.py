"""Decoy construction: build a decoy that mimics the protected table's shape,
seeded with juicy-looking fake rows (and a decoy credential when a key-like
column exists).

The decoy is three objects, so that every read carries attribution:

  _decoy_<t>        VIEW  -- the lure. Readable by anyone. Selects from the function.
  _decoy_<t>_read() FUNCTION (SECURITY DEFINER) -- logs who/where/when into
                    falseflure_alerts, then returns the rows.
  _decoy_<t>_data   TABLE -- the fake rows. Locked down so non-owners must go
                    through the view. Its scan counter backs the view: a direct
                    read (owner/superuser) still fires, just without attribution.
"""
from psycopg import sql


def fake_value(col, dtype, i):
    lc = col.lower()
    if "email" in lc:
        return f"ceo-personal{i}@internal-ops.example"
    if "api_key" in lc or "apikey" in lc:
        return f"sk_live_DECOY{i:04d}deadbeefc0ffee"
    if "password" in lc or "passwd" in lc or "pwd" in lc or "secret" in lc:
        return f"DECOY-secret-{i}"
    if "token" in lc:
        return f"tok_DECOY{i:04d}"
    if "name" in lc:
        return f"Executive Account (do not touch) {i}"
    if "phone" in lc:
        return "+1-555-0100"
    if dtype in ("integer", "bigint", "smallint", "numeric"):
        return str(10000 + i)
    if dtype == "boolean":
        return "true"
    if "timestamp" in dtype or dtype == "date":
        return "now()"
    return f"decoy-{i}"


def decoy_names(protected_table):
    """(view, data_table, function) names for a protected table."""
    base = f"_decoy_{protected_table}"
    return base, f"{base}_data", f"{base}_read"


def _drop_existing(cur, view, data, func):
    """Remove a previous decoy, including the pre-attribution layout where
    _decoy_<t> was a plain table."""
    cur.execute(
        "SELECT c.relkind FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = 'public' AND c.relname = %s",
        (view,),
    )
    row = cur.fetchone()
    if row:
        kind = sql.SQL("VIEW") if row[0] == "v" else sql.SQL("TABLE")
        cur.execute(sql.SQL("DROP {} public.{} CASCADE").format(kind, sql.Identifier(view)))
    cur.execute(sql.SQL("DROP FUNCTION IF EXISTS public.{}() CASCADE").format(sql.Identifier(func)))
    cur.execute(sql.SQL("DROP TABLE IF EXISTS public.{} CASCADE").format(sql.Identifier(data)))


def create_decoy(cur, protected_table, coltypes, n_rows=3):
    """Create the decoy view/function/data-table trio, seed n_rows fake rows.

    Returns (decoy_view_name, decoy_data_table_name, [decoy_credentials]).

    IMPORTANT: we never SELECT the decoy here. Reading it would log an event and
    move the scan counter, i.e. a false DECOY_READ on the first check. We collect
    decoy credentials from the values as we build them instead.
    """
    view, data, func = decoy_names(protected_table)
    v, d, f = sql.Identifier(view), sql.Identifier(data), sql.Identifier(func)
    _drop_existing(cur, view, data, func)

    coldefs = sql.SQL(", ").join(
        sql.SQL("{} text").format(sql.Identifier(col)) for col, _ in coltypes  # all text: simplest faithful mimic
    )
    cur.execute(sql.SQL("CREATE TABLE public.{} ({})").format(d, coldefs))

    # Lock the data table: only the owner (and so the SECURITY DEFINER function)
    # reads it. Managed platforms add default grants to named roles, so revoke
    # from every grantee, not just PUBLIC.
    cur.execute(sql.SQL("REVOKE ALL ON public.{} FROM PUBLIC").format(d))
    cur.execute(
        "SELECT DISTINCT grantee FROM information_schema.table_privileges "
        "WHERE table_schema = 'public' AND table_name = %s "
        "AND grantee NOT IN (current_user, 'PUBLIC')",
        (data,),
    )
    for (grantee,) in cur.fetchall():
        cur.execute(sql.SQL("REVOKE ALL ON public.{} FROM {}").format(d, sql.Identifier(grantee)))

    decoy_keys = []
    for i in range(1, n_rows + 1):
        vals = [fake_value(col, dt, i) for col, dt in coltypes]
        for val in vals:
            if isinstance(val, str) and val.startswith("sk_live_DECOY"):
                decoy_keys.append(val)
        placeholders = sql.SQL(", ").join([sql.Placeholder()] * len(vals))
        cur.execute(sql.SQL("INSERT INTO public.{} VALUES ({})").format(d, placeholders), vals)

    # The logging function. session_user (not current_user) because inside a
    # SECURITY DEFINER function current_user is the owner. The insert is wrapped
    # so a read-only transaction still gets its rows (no error to tip off the
    # reader); the scan counter on the data table still catches that read.
    cur.execute(
        sql.SQL(
            """
            CREATE FUNCTION public.{f}() RETURNS SETOF public.{d}
            LANGUAGE plpgsql VOLATILE SECURITY DEFINER
            SET search_path = pg_catalog, pg_temp
            AS $ff$
            DECLARE
              v_role text := nullif(current_setting('role', true), 'none');
              v_addr text := host(inet_client_addr());
              v_app  text := nullif(current_setting('application_name', true), '');
            BEGIN
              BEGIN
                INSERT INTO public.falseflure_alerts
                       (kind, detail, source, db_user, db_role, client_addr, app_name, reported)
                VALUES ('DECOY_READ', {detail},
                        concat_ws(' ', 'user=' || session_user, 'role=' || v_role,
                                       'addr=' || coalesce(v_addr, 'local-socket'), 'app=' || v_app),
                        session_user, v_role, v_addr, v_app, false);
              EXCEPTION WHEN OTHERS THEN
                NULL;
              END;
              RETURN QUERY SELECT * FROM public.{d};
            END
            $ff$
            """
        ).format(f=f, d=d, detail=sql.Literal(f"decoy '{view}' was read"))
    )
    cur.execute(sql.SQL("CREATE VIEW public.{} AS SELECT * FROM public.{}()").format(v, f))
    # The lure must be reachable by whoever is snooping; it only holds fake data.
    cur.execute(sql.SQL("GRANT SELECT ON public.{} TO PUBLIC").format(v))
    return view, data, decoy_keys
