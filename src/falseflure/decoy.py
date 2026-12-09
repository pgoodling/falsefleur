"""Decoy construction: build a table that mimics the protected table's shape,
seeded with juicy-looking fake rows (and a decoy credential when a key-like
column exists).
"""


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


def create_decoy(cur, protected_table, coltypes, n_rows=3):
    """Create _decoy_<protected_table> mimicking its columns, seed n_rows fake rows.

    Returns (decoy_table_name, [decoy_credentials]).

    IMPORTANT: we never SELECT the decoy table here. Reading it would move its
    scan-counter and show up as a false DECOY_READ on the first check (counters
    lag). We collect decoy credentials from the values as we build them instead.
    """
    decoy = f"_decoy_{protected_table}"
    coldefs = ", ".join(f'"{col}" text' for col, _ in coltypes)  # all text: simplest faithful mimic
    cur.execute(f'DROP TABLE IF EXISTS "{decoy}"')
    cur.execute(f'CREATE TABLE "{decoy}" ({coldefs})')

    decoy_keys = []
    for i in range(1, n_rows + 1):
        vals = [fake_value(col, dt, i) for col, dt in coltypes]
        for v in vals:
            if isinstance(v, str) and v.startswith("sk_live_DECOY"):
                decoy_keys.append(v)
        placeholders = ", ".join(["%s"] * len(vals))
        cur.execute(f'INSERT INTO "{decoy}" VALUES ({placeholders})', vals)
    return decoy, decoy_keys
