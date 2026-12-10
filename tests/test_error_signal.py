"""Error-rate (rollback-spike) signal: pure threshold logic + live probing."""
import psycopg
from psycopg import sql

from falsefleur import cli, monitor, response


def S(commit, rollback, deadlocks=0):
    return {"commit": commit, "rollback": rollback, "deadlocks": deadlocks}


# ---- pure: seed_error_baseline ----

def test_seed_baseline_uses_lifetime_ratio():
    assert monitor.seed_error_baseline(S(900, 100)) == 0.1


def test_seed_baseline_defaults_when_little_history():
    # < 100 transactions total -> fall back to the default, don't trust noise.
    assert monitor.seed_error_baseline(S(10, 5)) == monitor.ERROR_BASELINE_DEFAULT


# ---- pure: assess_error_rate ----

def test_quiet_interval_no_spike():
    r = monitor.assess_error_rate(S(1000, 10), S(1100, 11), 0.01)
    assert r["spike"] is False and r["enough"] is True


def test_burst_of_errors_spikes():
    r = monitor.assess_error_rate(S(1000, 10), S(1005, 70), 0.01)  # 60 errors in 65
    assert r["spike"] is True
    assert "error rate spiked" in r["detail"]
    assert "not individually attributed" in r["detail"]


def test_counter_reset_never_spikes():
    # pg_stat_reset / crash recovery sends deltas negative; re-seed, never alert.
    r = monitor.assess_error_rate(S(1005, 70), S(1000, 10), 0.01)
    assert r["reset"] is True and r["spike"] is False


def test_too_few_transactions_holds_judgement():
    r = monitor.assess_error_rate(S(1000, 0), S(1010, 15), 0.01)  # window 25 < min_sample 30
    assert r["enough"] is False and r["spike"] is False


def test_absolute_floor_blocks_tiny_ratio_over_tiny_baseline():
    # 8% rollbacks is 80x a 0.1% baseline, but below the 10% floor -> no alert.
    r = monitor.assess_error_rate(S(0, 0), S(276, 24), 0.001)  # 24 errors in 300 = 8%
    assert r["spike"] is False


def test_min_errors_gate_blocks_small_absolute_count():
    # 40% ratio, but only 12 failures -> below min_errors (15) for normal -> no alert.
    r = monitor.assess_error_rate(S(0, 0), S(18, 12), 0.01)
    assert r["errors"] == 12 and r["spike"] is False


def test_high_baseline_db_needs_a_real_multiple():
    # A database that already rolls back 20% of the time shouldn't alert at 25%.
    r = monitor.assess_error_rate(S(0, 0), S(150, 50), 0.20)  # 25% ratio
    assert r["spike"] is False


def test_sensitivity_changes_the_verdict():
    prev, cur = S(0, 0), S(30, 10)  # 40 txns, 10 errors, 25% ratio
    assert monitor.assess_error_rate(prev, cur, 0.01, "normal")["spike"] is False  # min_errors 15
    assert monitor.assess_error_rate(prev, cur, 0.01, "high")["spike"] is True     # min_errors 8


def test_baseline_adapts_on_quiet_interval_but_not_on_spike():
    quiet = monitor.assess_error_rate(S(0, 0), S(95, 5), 0.01)  # 5% quiet, well sampled
    assert quiet["new_baseline"] > 0.01  # EWMA drifted up toward observed normal
    spike = monitor.assess_error_rate(S(0, 0), S(10, 90), 0.01)  # attack
    assert spike["new_baseline"] == 0.01  # never learn an attack into the baseline


def test_deadlocks_noted_in_detail():
    r = monitor.assess_error_rate(S(1000, 10, 0), S(1005, 70, 3), 0.01)
    assert "3 deadlock(s)" in r["detail"]


# ---- pure: response advisor ----

def test_error_spike_advice_is_medium_and_investigative():
    plan = response.advice("ERROR_SPIKE", {"detail": "database error rate spiked: 60 ..."})
    assert plan["severity"] == "medium"
    assert plan["steps"] and any("pg_stat_activity" in (s.get("run") or "") for s in plan["steps"])
    # unattributed signal -> it must say so and point at the attributed signals
    assert "ff respond" in response.format_plan(plan)


# ---- live: against a real database ----

def _probe(dsn, n=60):
    """Fire n failing queries from a client connection, then close it so the
    rolled-back-transaction stats flush to pg_stat_database."""
    tables = ["secrets", "api_keys", "tokens", "passwords", "admin_users", "cards", "vault"]
    failed = 0
    with psycopg.connect(dsn, autocommit=True) as c:
        for i in range(n):
            try:
                c.execute(f'SELECT * FROM "{tables[i % len(tables)]}_does_not_exist"')
            except Exception:  # noqa: BLE001 -- the failure is the point
                failed += 1
    return failed


def test_error_spike_fires_on_a_burst_of_failing_queries(env):
    assert _probe(env.owner, 60) == 60
    fired = env.check_until("ERROR_SPIKE", timeout=10)
    assert fired, "expected ERROR_SPIKE after 60 failing queries"
    assert "error rate spiked" in fired[0]["detail"]


def test_error_stats_query_does_not_self_trigger_a_new_shape(env):
    # Regression: the error-rate query runs every check; it must be in the baseline,
    # or the first quiet check would falsely fire NEW_QUERY_SHAPE on the tool itself.
    if not env.pgss:
        import pytest
        pytest.skip("pg_stat_statements not available")
    env.settle()
    shapes = env.of_kind("NEW_QUERY_SHAPE")
    assert shapes == [], f"monitor's own queries leaked as new shapes: {[s['detail'] for s in shapes]}"


def test_decoy_read_does_not_leak_tool_queries_as_new_shapes(env):
    # Reading the decoy fires the logging function's own INSERT and other internal
    # queries that reference the install schema/decoy. Those must never surface as
    # NEW_QUERY_SHAPE (the read is already reported by DECOY_READ).
    if not env.pgss:
        import pytest
        pytest.skip("pg_stat_statements not available")
    env.run(env.owner, sql.SQL("SELECT * FROM {}").format(env.lure))
    assert env.check_until("DECOY_READ", timeout=10)
    schema, decoy = env.schema, env.state["decoy_table"]
    leaked = [a["detail"] for a in env.of_kind("NEW_QUERY_SHAPE")
              if schema in a["detail"] or decoy in a["detail"]]
    assert leaked == [], f"tool's own queries leaked as new shapes: {leaked}"


def test_no_error_spike_on_normal_traffic(env):
    with psycopg.connect(env.owner, autocommit=True) as c:
        for _ in range(80):
            c.execute("SELECT * FROM users").fetchall()
    env.settle()
    assert env.of_kind("ERROR_SPIKE") == []


def test_error_spike_alerts_once_until_it_subsides(env):
    _probe(env.owner, 60)
    assert env.check_until("ERROR_SPIKE", timeout=10)
    before = len(env.of_kind("ERROR_SPIKE"))
    env.check()
    env.check()
    assert len(env.of_kind("ERROR_SPIKE")) == before  # no re-fire without a fresh spike


def test_respond_briefs_a_recorded_error_spike(env, capsys):
    _probe(env.owner, 60)
    assert env.check_until("ERROR_SPIKE", timeout=10)
    cli.cmd_respond(env.owner)
    out = capsys.readouterr().out
    assert "ERROR_SPIKE" in out and "[MEDIUM]" in out
