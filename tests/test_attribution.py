"""End-to-end tests of decoy-read attribution against a real Postgres.
See conftest.py for how to point them at a server.
"""
import time

from psycopg import sql

from falseflure import cli, decoy, monitor


def test_decoy_read_alert_carries_user_address_and_timestamp(env):
    before = time.time()
    rows = env.run(env.attacker, sql.SQL("SELECT * FROM {}").format(env.lure), application_name="sqlmap")
    assert len(rows) == 12  # the lure reads like a normal table

    env.check()
    reads = env.of_kind("DECOY_READ")
    assert len(reads) == 1
    a = reads[0]
    assert a["extra"]["db_user"] == env.attacker_role
    assert a["extra"]["app_name"] == "sqlmap"
    assert a["extra"]["count"] == 1
    assert f"user={env.attacker_role}" in a["source"]
    assert a["extra"]["read_at"]

    # the same attribution is persisted in the alert log
    db_user, client_addr, our_addr, fired_epoch, reported = env.run(
        env.owner,
        sql.SQL("SELECT db_user, client_addr, host(inet_client_addr()), extract(epoch FROM fired_at), reported "
                "FROM {} WHERE kind = 'DECOY_READ'").format(env.q("alerts")),
    )[0]
    assert db_user == env.attacker_role
    assert client_addr == our_addr  # TCP: a real address; unix socket: both NULL
    assert before - 5 <= float(fired_epoch) <= time.time() + 5
    assert reported is True
    assert a["extra"]["client_addr"] == client_addr

    # alert once: later checks do not repeat it, and the scan counter that the
    # same read moved is not double-reported as an unattributed read.
    env.fired.clear()
    env.settle()
    assert env.of_kind("DECOY_READ") == []


def test_repeated_reads_from_one_source_are_one_alert_with_a_count(env):
    env.run(env.attacker, *[sql.SQL("SELECT * FROM {} LIMIT 1").format(env.lure)] * 5)
    env.check()
    (a,) = env.of_kind("DECOY_READ")
    assert a["extra"]["count"] == 5
    assert a["extra"]["db_user"] == env.attacker_role
    assert len(a["extra"]["alert_ids"]) == 5  # every read is still its own row in the log


def test_set_role_is_captured_alongside_session_user(env):
    owner = env.run(env.owner, "SELECT session_user")[0][0]
    env.run(env.owner,
            sql.SQL("SET ROLE {}").format(sql.Identifier(env.attacker_role)),
            sql.SQL("SELECT * FROM {}").format(env.lure))
    env.check()
    (a,) = env.of_kind("DECOY_READ")
    assert a["extra"]["db_user"] == owner
    assert a["extra"]["db_role"] == env.attacker_role


def test_normal_traffic_never_fires_decoy_read(env):
    for i in range(200):
        env.run(env.attacker,
                sql.SQL("SELECT id, email FROM users WHERE id = {}").format(i),
                sql.SQL("SELECT * FROM orders WHERE user_id = {}").format(i))
    env.settle()
    assert env.of_kind("DECOY_READ") == []
    assert env.of_kind("DECOY_TAMPERED") == []
    assert env.run(env.owner, sql.SQL("SELECT count(*) FROM {} WHERE kind = 'DECOY_READ'")
                   .format(env.q("alerts")))[0][0] == 0


def test_lure_name_is_natural_and_changes_between_installs(env):
    names = {env.state["decoy_table"]}
    for _ in range(6):
        cli.cmd_init(env.owner)
        names.add(env.state["decoy_table"])
    assert len(names) > 1  # 14 candidates, 7 draws: a repeat-only run is ~1 in 10^7
    assert all(n in {p.format(t="users") for p in decoy.LURE_PATTERNS} for n in names)

    # nothing an attacker can list carries a tell-tale name, and re-init left one lure
    visible = env.run(env.attacker, "SELECT relname FROM pg_class c JOIN pg_namespace n "
                                    "ON n.oid = c.relnamespace WHERE n.nspname = 'public'")
    assert not [r[0] for r in visible if "decoy" in r[0].lower() or "falseflure" in r[0].lower()]
    assert env.run(env.owner, "SELECT count(*) FROM pg_views WHERE schemaname = 'public' "
                              "AND viewname <> 'pg_stat_statements'"
                              " AND viewname NOT LIKE 'pg\\_stat\\_statements%'")[0][0] == 1


def test_fake_rows_look_real_and_keep_the_real_column_types(env):
    types = dict(env.run(env.owner, sql.SQL(
        "SELECT a.column_name, a.data_type = b.data_type FROM information_schema.columns a "
        "JOIN information_schema.columns b ON b.column_name = a.column_name AND b.table_name = {} "
        "WHERE a.table_name = 'users' AND a.table_schema = 'public' AND b.table_schema = 'public'"
    ).format(sql.Literal(env.state["decoy_table"]))))
    assert len(types) == 7 and all(types.values())

    rows = env.run(env.attacker, sql.SQL("SELECT * FROM {}").format(env.lure))
    flat = " ".join(str(v) for row in rows for v in row).lower()
    assert "decoy" not in flat and "now()" not in flat and "do not touch" not in flat
    keys = [row[4] for row in rows]
    assert len(set(keys)) == 12 and all(k.startswith("sk_live_") for k in keys)
    assert sorted(keys) == sorted(env.state["decoy_keys"])  # what mechanism C watches for


def test_upgrade_from_fixed_name_layout_removes_old_decoy(env):
    env.run(env.owner,
            "CREATE TABLE _decoy_users (id text)",
            "CREATE TABLE falseflure_alerts_old (id int)")
    cli.cmd_init(env.owner)
    left = env.run(env.owner, "SELECT count(*) FROM pg_class WHERE relname LIKE '\\_decoy\\_%'")[0][0]
    assert left == 0
    assert env.run(env.owner, "SELECT to_regclass('falseflure_alerts_old') IS NOT NULL")[0][0]  # not ours: untouched


def test_reconcile_counter_handles_lagging_stats():
    # event seen now, counter catches up on the next check: never double-reported
    pending, unattributed = monitor.reconcile_counter(baseline=0, current=0, pending=0, n_events=1)
    assert (pending, unattributed) == (1, 0)
    pending, unattributed = monitor.reconcile_counter(baseline=0, current=1, pending=pending, n_events=0)
    assert (pending, unattributed) == (0, 0)
    # one logged read + one unlogged read in the same interval
    assert monitor.reconcile_counter(0, 2, 0, 1) == (0, 1)
