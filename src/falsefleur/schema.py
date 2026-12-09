"""Schema inspection: find the most valuable-looking table to mimic.

The scoring is deliberately simple (keyword weight on column names). It is the
crudest honest version of "where is the sensitive data" -- a smarter scorer would
also weigh row counts, foreign-key centrality and PII value patterns. See
docs/concept.md for the open to-do list.
"""

# Column-name hints that mark a table as holding valuable/sensitive data.
SENSITIVE_HINTS = {
    "password": 5, "passwd": 5, "pwd": 5, "secret": 5, "api_key": 5, "apikey": 5,
    "token": 4, "ssn": 5, "card": 4, "cvv": 5, "credit": 4, "iban": 4,
    "email": 2, "phone": 2, "address": 1, "dob": 2, "salary": 3, "balance": 3,
    "role": 1, "is_admin": 3, "admin": 2,
}


def score_tables(cur):
    """Return [(score, table, [columns])] for real user base tables, most valuable first.

    Only genuine base tables in 'public' -- never views, extension objects, or our own
    tables (a view like pg_stat_statements must never be treated as something to protect).
    """
    cur.execute(
        """
        SELECT c.table_name, array_agg(c.column_name::text ORDER BY c.ordinal_position)
        FROM information_schema.columns c
        JOIN information_schema.tables t
          ON t.table_schema = c.table_schema AND t.table_name = c.table_name
        WHERE c.table_schema = 'public'
          AND t.table_type = 'BASE TABLE'
          AND c.table_name NOT LIKE '\\_decoy\\_%' ESCAPE '\\'
          AND c.table_name NOT LIKE 'pg\\_%' ESCAPE '\\'
          -- LEGACY-COMPAT: these are our own alert/state tables from earlier
          -- installs (pre-rename 'falseflure_alerts', the older 'deceptor_alerts',
          -- and 'learned_shapes'). Keep them verbatim -- do NOT rename to
          -- falsefleur_* -- so we never pick a leftover of our own to protect.
          AND c.table_name NOT IN ('falseflure_alerts', 'deceptor_alerts', 'learned_shapes')
        GROUP BY c.table_name
        """
    )
    scored = []
    for tbl, cols in cur.fetchall():
        score = 0
        for col in cols:
            lc = col.lower()
            for hint, weight in SENSITIVE_HINTS.items():
                if hint in lc:
                    score += weight
        scored.append((score, tbl, cols))
    scored.sort(reverse=True, key=lambda r: r[0])
    return scored


def column_types(cur, tbl):
    cur.execute(
        """
        SELECT column_name, data_type
        FROM information_schema.columns
        WHERE table_schema = 'public' AND table_name = %s
        ORDER BY ordinal_position
        """,
        (tbl,),
    )
    return cur.fetchall()
