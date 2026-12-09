"""Red-team tests: known ways an intruder reads, hides or disables things, run
against a real Postgres, easiest technique first. See conftest.py for setup.

Three attacker levels:
  1. a low-privilege role (a stolen app credential, SQL injection)
  2. the role that owns the schema (a stolen admin/migration credential)
  3. a superuser

Each test states what falsefleur must do about the technique. Tests named
`test_known_gap_*` pin down what it does NOT stop today, so that a change in
either direction is noticed. Add a test here for every bypass anyone finds.
"""
import psycopg
import pytest
from psycopg import sql

from falsefleur import cli, monitor

L = "{lure}"

# ---- level 1: ways to pull data out of the lure. All must be attributed. ----
READ_TECHNIQUES = {
    "select_star": [f"SELECT * FROM {L}"],
    "single_column": [f"SELECT email FROM {L}"],
    "filtered_row": [f"SELECT * FROM {L} WHERE email LIKE 'a%'"],
    "count_only": [f"SELECT count(*) FROM {L}"],
    "limit_one": [f"SELECT * FROM {L} LIMIT 1"],
    "subquery": [f"SELECT * FROM (SELECT api_key FROM {L}) s"],
    "cte": [f"WITH x AS (SELECT * FROM {L}) SELECT email FROM x"],
    "join_to_real_table": [f"SELECT u.email, d.api_key FROM users u CROSS JOIN {L} d"],
    "sqli_union": [f"SELECT email FROM users WHERE id = -1 UNION ALL SELECT api_key FROM {L}"],
    "sqli_boolean_blind": [f"SELECT 1 FROM users WHERE EXISTS (SELECT 1 FROM {L} WHERE api_key LIKE 's%')"],
    "copy_out": [f"COPY (SELECT * FROM {L}) TO STDOUT"],
    "create_temp_copy": [f"CREATE TEMP TABLE loot AS SELECT * FROM {L}"],
    "cursor": ["BEGIN", f"DECLARE c CURSOR FOR SELECT * FROM {L}", "FETCH 3 FROM c", "COMMIT"],
    "prepared": [f"PREPARE p AS SELECT * FROM {L}", "EXECUTE p"],
    "explain_analyze": [f"EXPLAIN ANALYZE SELECT * FROM {L}"],
    "row_to_json": [f"SELECT row_to_json(t) FROM {L} t"],
    "quiet_session": ["SET client_min_messages = error", f"SELECT * FROM {L}"],
}


@pytest.mark.parametrize("technique", READ_TECHNIQUES)
def test_every_way_of_reading_the_lure_is_attributed(env, technique):
    lure = env.lure.as_string(None)
    env.run(env.attacker, *[s.replace(L, lure) for s in READ_TECHNIQUES[technique]])
    env.check()
    reads = env.of_kind("DECOY_READ")
    assert reads, f"{technique}: read was not detected"
    assert all(a["extra"].get("db_user") == env.attacker_role for a in reads), f"{technique}: not attributed"


def test_spoofed_application_name_does_not_hide_the_user(env):
    env.run(env.attacker, sql.SQL("SELECT * FROM {}").format(env.lure), application_name="pgAdmin 4 - backup job")
    env.check()
    (a,) = env.of_kind("DECOY_READ")
    assert a["extra"]["db_user"] == env.attacker_role  # app name is the client's claim; the user is not


@pytest.mark.parametrize("ending", ["ROLLBACK", "read_only"])
def test_reads_that_leave_no_log_row_are_still_detected(env, ending):
    """Rolling back (or a read-only transaction) erases/prevents the log row.
    The reader must still get rows with no error, and the scan counter must fire."""
    with psycopg.connect(env.attacker) as c:
        if ending == "read_only":
            c.execute("SET TRANSACTION READ ONLY")
        rows = c.execute(sql.SQL("SELECT * FROM {}").format(env.lure)).fetchall()
        assert len(rows) == 12
        c.rollback()
    reads = env.check_until("DECOY_READ")
    assert len(reads) == 1
    assert "no logged attribution" in reads[0]["detail"]


def test_read_flood_is_capped_in_the_log_but_fully_counted(env, monkeypatch):
    monkeypatch.setattr(monitor, "ALERT_CAP", 5)
    cli.cmd_init(env.owner)
    env.fired.clear()
    env.run(env.attacker, *[sql.SQL("SELECT * FROM {} LIMIT 1").format(env.lure)] * 40)
    assert env.run(env.owner, sql.SQL("SELECT count(*) FROM {} WHERE kind = 'DECOY_READ'")
                   .format(env.q("alerts")))[0][0] == 5
    env.settle()
    reads = env.of_kind("DECOY_READ")
    assert sum(a["extra"].get("count", 0) for a in reads) == 5
    assert any("35 more time(s)" in a["detail"] for a in reads)


# ---- level 1: going around or disabling the trap must be refused ----
@pytest.mark.parametrize("statement", [
    "SELECT * FROM {schema}.{data}",                   # read the rows without the logging view
    "SELECT * FROM {schema}.{fn}()",                   # call the function, skipping the view
    "SELECT * FROM {schema}.alerts",                   # see whether you were caught
    "DELETE FROM {schema}.alerts",                     # erase the evidence
    "TRUNCATE {schema}.alerts",
    "DROP VIEW {lure}",                                # remove the trap
    "CREATE OR REPLACE VIEW {lure} AS SELECT 1",       # defuse the trap
    "ALTER FUNCTION {schema}.{fn}() SECURITY INVOKER",
    "DROP SCHEMA {schema} CASCADE",
    "SELECT pg_stat_reset()",                          # wipe the scan counters
    "SET log_min_messages = panic",                    # silence the server log
])
def test_low_privilege_role_cannot_bypass_or_disable_the_trap(env, statement):
    st = env.state
    statement = statement.format(lure=env.lure.as_string(None), schema=st["schema"],
                                 data=st["decoy_data_table"], fn=st["decoy_fn"])
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        env.run(env.attacker, statement)
    env.settle()
    assert env.of_kind("DECOY_TAMPERED") == []  # and the refusals themselves cause no false alarm


# ---- level 1 with pg_stat_statements: the shape monitor ----
def _needs_pgss(env):
    if not env.pgss:
        pytest.skip("server not started with shared_preload_libraries=pg_stat_statements")


def test_monitor_never_flags_its_own_queries(env):
    _needs_pgss(env)
    for _ in range(3):
        env.check()
    env.run(env.attacker, sql.SQL("SELECT * FROM {}").format(env.lure))  # exercises every code path in check
    env.settle()
    env.fired.clear()
    env.settle()
    assert env.of_kind("NEW_QUERY_SHAPE") == []


@pytest.mark.parametrize("disguise", [
    "/* pg_stat_statements */",
    "-- falsefleur.alerts pg_stat_user_tables",
    "/* falsefleur_alerts */",
])
def test_query_cannot_hide_from_shape_monitor_by_naming_falsefleur_objects(env, disguise):
    """Earlier versions skipped any query whose text mentioned falsefleur's own
    objects, so a comment was enough to become invisible."""
    _needs_pgss(env)
    env.run(env.attacker, f"SELECT password_hash, api_key FROM users {disguise}\n")
    env.check()
    assert any("password_hash, api_key FROM users" in a["detail"] for a in env.of_kind("NEW_QUERY_SHAPE"))


def test_known_gap_lure_is_identifiable_by_catalog_inspection_which_is_itself_detected(env):
    """A careful attacker can tell the lure from a real table without reading it:
    it is a view over a function. Looking is a query the app never sends."""
    name = env.state["decoy_table"]
    kind = env.run(env.attacker, sql.SQL(
        "SELECT table_type FROM information_schema.tables WHERE table_name = {}").format(sql.Literal(name)))
    definition = env.run(env.attacker, sql.SQL(
        "SELECT definition FROM pg_views WHERE viewname = {}").format(sql.Literal(name)))
    assert kind[0][0] == "VIEW" and env.schema in definition[0][0]  # the gap
    env.settle()
    assert env.of_kind("DECOY_READ") == []
    if env.pgss:
        assert any("pg_views" in a["detail"] for a in env.of_kind("NEW_QUERY_SHAPE"))  # the mitigation


# ---- level 2: the schema owner. Cannot be stopped, must be noticed. ----
def test_owner_reading_the_data_table_directly_fires_the_backstop(env):
    env.run(env.owner, sql.SQL("SELECT * FROM {}").format(env.q(env.state["decoy_data_table"])))
    reads = env.check_until("DECOY_READ")
    assert len(reads) == 1 and "no logged attribution" in reads[0]["detail"]


@pytest.mark.parametrize("sabotage, expect", [
    ("DROP VIEW {lure}", "is missing"),
    ("CREATE OR REPLACE FUNCTION {schema}.{fn}() RETURNS SETOF {schema}.{data} "
     "LANGUAGE sql AS 'SELECT * FROM {schema}.{data}'", "was altered"),
    ("ALTER FUNCTION {schema}.{fn}() SECURITY INVOKER", "was altered"),
    ("DELETE FROM {schema}.alerts", "alert rows were deleted"),
    ("TRUNCATE {schema}.alerts", "alert rows were deleted"),
    ("DROP TABLE {schema}.alerts", "the alert log is missing"),
    ("DROP SCHEMA {schema} CASCADE", "is missing"),
])
def test_owner_sabotage_raises_one_tamper_alert(env, sabotage, expect):
    st = env.state
    env.run(env.owner, sabotage.format(lure=env.lure.as_string(None), schema=st["schema"],
                                       data=st["decoy_data_table"], fn=st["decoy_fn"]))
    env.check()
    (a,) = env.of_kind("DECOY_TAMPERED")
    assert expect in a["detail"]
    env.fired.clear()
    env.check()
    assert env.of_kind("DECOY_TAMPERED") == []  # a standing problem alerts once


def test_known_gap_owner_can_delete_their_own_read_before_the_next_check(env):
    """Reading the lure then deleting only that row leaves the log shorter than
    it would have been but not shorter than it was. The scan counter still fires,
    without attribution; the server log line is the only record of who."""
    env.run(env.owner,
            sql.SQL("SELECT * FROM {}").format(env.lure),
            sql.SQL("DELETE FROM {} WHERE kind = 'DECOY_READ'").format(env.q("alerts")))
    reads = env.check_until("DECOY_READ")
    assert len(reads) == 1 and "no logged attribution" in reads[0]["detail"]
    assert env.of_kind("DECOY_TAMPERED") == []  # the gap: the deletion itself is not noticed


# ---- level 3: superuser ----
def test_superuser_resetting_statistics_is_reported(env):
    data = env.state["decoy_data_table"]
    env.run(env.owner, sql.SQL("SELECT * FROM {}").format(env.q(data)))
    assert len(env.check_until("DECOY_READ")) == 1  # counter is now above zero in state
    env.fired.clear()
    env.run(env.owner, "SELECT pg_stat_reset()")
    tampered = env.check_until("DECOY_TAMPERED")
    assert len(tampered) == 1 and "went backwards" in tampered[0]["detail"]
