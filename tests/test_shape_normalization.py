"""The query-shape normalization layer (the moat).

Two kinds of test:
  - pure-function tests of normalize_query / shape_fingerprint (no database);
  - DB-backed tests proving that at the live monitor level, IN-list length and
    ORDER BY column no longer spawn a new shape per variant, while a genuinely
    different access pattern still does.
"""
import pytest

from falsefleur import monitor


# ---- pure-function: what collapses, what must not ----

def test_in_list_length_collapses():
    short = "SELECT * FROM t WHERE id IN ($1, $2)"
    long = "SELECT * FROM t WHERE id IN ($1, $2, $3, $4, $5, $6)"
    assert monitor.shape_fingerprint(short) == monitor.shape_fingerprint(long)
    assert "IN (...)" in monitor.normalize_query(long)


def test_order_by_column_collapses():
    by_name = "SELECT * FROM t ORDER BY name"
    by_date = "SELECT * FROM t ORDER BY created_at DESC"
    assert monitor.shape_fingerprint(by_name) == monitor.shape_fingerprint(by_date)


def test_order_by_preserves_trailing_clause():
    assert monitor.normalize_query("SELECT * FROM t ORDER BY name ASC LIMIT $1") == \
        "SELECT * FROM t ORDER BY ... LIMIT $?"


def test_in_list_with_trailing_placeholder_collapses():
    # the regression: folding the IN-list shifts the LIMIT placeholder number
    a = "SELECT * FROM t WHERE id IN ($1, $2) LIMIT $3"
    b = "SELECT * FROM t WHERE id IN ($1, $2, $3, $4) LIMIT $5"
    assert monitor.shape_fingerprint(a) == monitor.shape_fingerprint(b)


def test_in_and_order_by_together_collapse():
    a = "SELECT * FROM t WHERE id IN ($1, $2) ORDER BY a LIMIT $3"
    b = "SELECT * FROM t WHERE id IN ($1, $2, $3) ORDER BY b DESC LIMIT $4"
    assert monitor.shape_fingerprint(a) == monitor.shape_fingerprint(b)


def test_whitespace_is_normalized():
    assert monitor.shape_fingerprint("SELECT   *\n  FROM   t") == \
        monitor.shape_fingerprint("SELECT * FROM t")


def test_distinct_access_patterns_stay_distinct():
    # different projection, different table, and a bulk dump must NOT collapse
    assert monitor.shape_fingerprint("SELECT a FROM t") != monitor.shape_fingerprint("SELECT b FROM t")
    assert monitor.shape_fingerprint("SELECT * FROM users") != monitor.shape_fingerprint("SELECT * FROM orders")
    assert monitor.shape_fingerprint("SELECT id FROM users WHERE id IN ($1, $2)") != \
        monitor.shape_fingerprint("SELECT password_hash, api_key FROM users")


def test_group_by_is_not_folded():
    # only ORDER BY columns are folded; GROUP BY stays distinguishing
    assert "GROUP BY a" in monitor.normalize_query("SELECT a, count(*) FROM t GROUP BY a")
    assert monitor.shape_fingerprint("SELECT a, count(*) FROM t GROUP BY a") != \
        monitor.shape_fingerprint("SELECT b, count(*) FROM t GROUP BY b")


def test_normalize_handles_empty():
    assert monitor.normalize_query(None) == ""
    assert monitor.normalize_query("") == ""


# ---- DB-backed: the live monitor, via the `env` fixture ----

def _pgss(env):
    if not env.pgss:
        pytest.skip("pg_stat_statements not available")


def test_in_list_variants_are_one_shape_live(env):
    _pgss(env)
    env.run(env.attacker, "SELECT id FROM users WHERE id IN (1, 2)")
    env.check()
    env.run(env.attacker, "SELECT id FROM users WHERE id IN (1, 2, 3, 4, 5, 6)")
    env.check()
    folded = [a for a in env.of_kind("NEW_QUERY_SHAPE") if "IN (...)" in a["detail"]]
    assert len(folded) == 1  # one family, not one alert per IN-list length


def test_order_by_variants_are_one_shape_live(env):
    _pgss(env)
    env.run(env.attacker, "SELECT id FROM users ORDER BY email")
    env.check()
    env.run(env.attacker, "SELECT id FROM users ORDER BY full_name DESC")
    env.check()
    folded = [a for a in env.of_kind("NEW_QUERY_SHAPE") if "ORDER BY ..." in a["detail"]]
    assert len(folded) == 1  # one family, not one alert per sort column


def test_a_genuinely_new_shape_still_fires_live(env):
    """Normalization must not over-collapse: a new projection is still caught."""
    _pgss(env)
    env.run(env.attacker, "SELECT id FROM users WHERE id IN (1, 2)")
    env.check()
    before = len(env.of_kind("NEW_QUERY_SHAPE"))
    env.run(env.attacker, "SELECT id, email, password_hash FROM users")  # new access pattern
    env.check()
    assert len(env.of_kind("NEW_QUERY_SHAPE")) == before + 1


def test_upgrade_rebaselines_instead_of_flooding(env):
    """State from before this scheme must re-baseline silently, not alert on every shape."""
    _pgss(env)
    # simulate pre-normalization state: integer queryids + no scheme marker
    import json
    from falsefleur import state as state_mod
    st = state_mod.load_state()
    st["learned_shapes"] = [111, 222, 333]   # old-format fingerprints
    st["alerted_shapes"] = []
    st.pop("shape_scheme", None)
    with open(state_mod.STATE_FILE, "w") as f:
        json.dump(st, f)
    env.fired.clear()
    env.check()
    assert env.of_kind("NEW_QUERY_SHAPE") == []           # no flood
    assert state_mod.load_state()["shape_scheme"] == monitor.SHAPE_SCHEME  # re-baselined
