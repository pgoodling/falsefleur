"""End-to-end test of decoy-read attribution against a real Postgres.

Set FALSEFLURE_TEST_DSN to a superuser URL (e.g. a throwaway container):

    FALSEFLURE_TEST_DSN=postgresql://postgres:pass@localhost:5432/postgres pytest

The test creates and drops its own database and attacker role; it touches
nothing else on the server. Skipped when the variable is unset.
"""
import os
import secrets
import time

import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo

from falseflure import cli, monitor, state as state_mod

DSN = os.environ.get("FALSEFLURE_TEST_DSN")
pytestmark = pytest.mark.skipif(not DSN, reason="FALSEFLURE_TEST_DSN not set")

DECOY = "_decoy_users"
DECOY_DATA = "_decoy_users_data"


@pytest.fixture
def env(tmp_path, monkeypatch):
    """A fresh database with a small app schema, an attacker role, and ff init run."""
    suffix = secrets.token_hex(4)
    dbname, attacker, password = f"ff_test_{suffix}", f"ff_attacker_{suffix}", secrets.token_hex(8)
    monkeypatch.setattr(state_mod, "STATE_FILE", str(tmp_path / "state.json"))
    monkeypatch.delenv("FALSEFLURE_WEBHOOK", raising=False)

    fired = []
    monkeypatch.setattr(
        cli, "alert",
        lambda kind, detail, source="", extra=None: fired.append(
            {"kind": kind, "detail": detail, "source": source, "extra": extra or {}}
        ),
    )

    with psycopg.connect(DSN, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(dbname)))
        admin.execute(
            sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(sql.Identifier(attacker), sql.Literal(password))
        )
    owner_dsn = make_conninfo(DSN, dbname=dbname)
    attacker_dsn = make_conninfo(DSN, dbname=dbname, user=attacker, password=password)
    try:
        with psycopg.connect(owner_dsn, autocommit=True) as c:
            c.execute("CREATE TABLE users(id serial PRIMARY KEY, email text, password_hash text, api_key text)")
            c.execute("CREATE TABLE orders(id serial PRIMARY KEY, user_id int, amount_cents int)")
            c.execute("INSERT INTO users(email, password_hash, api_key) VALUES ('a@x.test', 'h', 'k')")
            c.execute(sql.SQL("GRANT SELECT ON users, orders TO {}").format(sql.Identifier(attacker)))
        cli.cmd_init(owner_dsn)
        fired.clear()
        yield {"owner": owner_dsn, "attacker": attacker_dsn, "attacker_role": attacker, "fired": fired}
    finally:
        with psycopg.connect(DSN, autocommit=True) as admin:
            admin.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(dbname)))
            admin.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(attacker)))


def _decoy_reads(fired):
    return [a for a in fired if a["kind"] == "DECOY_READ"]


def _check_until(env, predicate, timeout=10):
    """Run check until predicate(fired) holds; scan counters flush asynchronously."""
    deadline = time.time() + timeout
    while True:
        cli.cmd_check(env["owner"], quiet=True)
        if predicate(env["fired"]) or time.time() > deadline:
            return
        time.sleep(0.5)


def test_decoy_read_alert_carries_user_address_and_timestamp(env):
    before = time.time()
    with psycopg.connect(env["attacker"], autocommit=True, application_name="sqlmap") as c:
        rows = c.execute(sql.SQL("SELECT * FROM {}").format(sql.Identifier(DECOY))).fetchall()
    assert len(rows) == 3  # the lure reads like a normal table

    cli.cmd_check(env["owner"], quiet=True)
    reads = _decoy_reads(env["fired"])
    assert len(reads) == 1
    a = reads[0]
    assert a["extra"]["db_user"] == env["attacker_role"]
    assert a["extra"]["app_name"] == "sqlmap"
    assert f"user={env['attacker_role']}" in a["source"]
    assert a["extra"]["read_at"]

    # the same attribution is persisted in falseflure_alerts
    with psycopg.connect(env["owner"], autocommit=True) as c:
        row = c.execute(
            "SELECT db_user, client_addr, host(inet_client_addr()), extract(epoch FROM fired_at), reported "
            "FROM falseflure_alerts WHERE kind = 'DECOY_READ'"
        ).fetchone()
    db_user, client_addr, our_addr, fired_epoch, reported = row
    assert db_user == env["attacker_role"]
    assert client_addr == our_addr  # TCP: a real address; unix socket: both NULL
    assert before - 5 <= float(fired_epoch) <= time.time() + 5
    assert reported is True
    assert a["extra"]["client_addr"] == client_addr

    # alert once: a second check does not repeat it, and the scan counter that the
    # same read moved is not double-reported as an unattributed read.
    env["fired"].clear()
    time.sleep(1.5)
    cli.cmd_check(env["owner"], quiet=True)
    cli.cmd_check(env["owner"], quiet=True)
    assert _decoy_reads(env["fired"]) == []


def test_each_read_is_a_separate_attributed_event(env):
    with psycopg.connect(env["attacker"], autocommit=True) as c:
        for _ in range(5):
            c.execute(sql.SQL("SELECT * FROM {} LIMIT 1").format(sql.Identifier(DECOY))).fetchall()
    cli.cmd_check(env["owner"], quiet=True)
    reads = _decoy_reads(env["fired"])
    assert len(reads) == 5
    assert all(a["extra"]["db_user"] == env["attacker_role"] for a in reads)


def test_set_role_is_captured_alongside_session_user(env):
    with psycopg.connect(env["owner"], autocommit=True) as c:
        owner = c.execute("SELECT session_user").fetchone()[0]
        c.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(env["attacker_role"])))
        c.execute(sql.SQL("SELECT * FROM {}").format(sql.Identifier(DECOY))).fetchall()
    cli.cmd_check(env["owner"], quiet=True)
    (a,) = _decoy_reads(env["fired"])
    assert a["extra"]["db_user"] == owner
    assert a["extra"]["db_role"] == env["attacker_role"]


def test_read_only_transaction_still_returns_rows_and_is_detected(env):
    with psycopg.connect(env["attacker"]) as c:
        c.execute("SET TRANSACTION READ ONLY")
        rows = c.execute(sql.SQL("SELECT * FROM {}").format(sql.Identifier(DECOY))).fetchall()
        assert len(rows) == 3  # no error that would reveal the trap
    # nothing could be logged, so the counter backstop reports it (unattributed)
    _check_until(env, lambda fired: _decoy_reads(fired))
    reads = _decoy_reads(env["fired"])
    assert len(reads) == 1
    assert "scan-counter" in reads[0]["source"]


def test_non_owner_cannot_bypass_the_view(env):
    with psycopg.connect(env["attacker"], autocommit=True) as c:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            c.execute(sql.SQL("SELECT * FROM {}").format(sql.Identifier(DECOY_DATA)))


def test_direct_read_of_data_table_fires_unattributed_backstop(env):
    with psycopg.connect(env["owner"], autocommit=True) as c:
        c.execute(sql.SQL("SELECT * FROM {}").format(sql.Identifier(DECOY_DATA))).fetchall()
    _check_until(env, lambda fired: _decoy_reads(fired))
    reads = _decoy_reads(env["fired"])
    assert len(reads) == 1
    assert "bypassing the logging view" in reads[0]["detail"]
    assert reads[0]["extra"] == {}


def test_normal_traffic_never_fires_decoy_read(env):
    with psycopg.connect(env["attacker"], autocommit=True) as c:
        for i in range(200):
            c.execute("SELECT id, email FROM users WHERE id = %s", (i,)).fetchall()
            c.execute("SELECT * FROM orders WHERE user_id = %s", (i,)).fetchall()
    time.sleep(1.5)
    cli.cmd_check(env["owner"], quiet=True)
    cli.cmd_check(env["owner"], quiet=True)
    assert _decoy_reads(env["fired"]) == []
    with psycopg.connect(env["owner"], autocommit=True) as c:
        n = c.execute("SELECT count(*) FROM falseflure_alerts WHERE kind = 'DECOY_READ'").fetchone()[0]
    assert n == 0


def test_reconcile_counter_handles_lagging_stats():
    # event seen now, counter catches up on the next check: never double-reported
    pending, unattributed = monitor.reconcile_counter(baseline=0, current=0, pending=0, n_events=1)
    assert (pending, unattributed) == (1, 0)
    pending, unattributed = monitor.reconcile_counter(baseline=0, current=1, pending=pending, n_events=0)
    assert (pending, unattributed) == (0, 0)
    # one view read + one direct read in the same interval
    assert monitor.reconcile_counter(0, 2, 0, 1) == (0, 1)
    # stats reset
    assert monitor.reconcile_counter(10, 0, 3, 0) == (0, 0)
