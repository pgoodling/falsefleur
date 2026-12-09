"""Shared fixture for tests that need a real Postgres.

Set FALSEFLEUR_TEST_DSN to a superuser URL (e.g. a throwaway container):

    FALSEFLEUR_TEST_DSN=postgresql://postgres:pass@localhost:5432/postgres pytest

Each test gets its own database and low-privilege "attacker" role, both dropped
afterwards; nothing else on the server is touched. Tests using the `env`
fixture are skipped when the variable is unset. For the query-shape tests the
server must be started with shared_preload_libraries=pg_stat_statements.
"""
import os
import secrets
import time

import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo

from falsefleur import cli, state as state_mod

# Accept the current env var; keep the pre-rename FALSEFLURE_TEST_DSN working too.
DSN = os.environ.get("FALSEFLEUR_TEST_DSN") or os.environ.get("FALSEFLURE_TEST_DSN")


class Env:
    def __init__(self, owner, attacker, attacker_role, fired, pgss):
        self.owner, self.attacker, self.attacker_role = owner, attacker, attacker_role
        self.fired, self.pgss = fired, pgss

    @property
    def state(self):
        return state_mod.load_state()

    @property
    def lure(self):
        return sql.Identifier(self.state["decoy_table"])

    @property
    def schema(self):
        return self.state["schema"]

    def q(self, name):
        """A schema-qualified identifier inside this install's (random) schema."""
        return sql.Identifier(self.schema, name)

    def of_kind(self, kind):
        return [a for a in self.fired if a["kind"] == kind]

    def check(self):
        return cli.cmd_check(self.owner, quiet=True)

    def check_until(self, kind, timeout=10):
        """Run check until an alert of `kind` has fired; scan counters flush asynchronously."""
        deadline = time.time() + timeout
        while True:
            self.check()
            if self.of_kind(kind) or time.time() > deadline:
                return self.of_kind(kind)
            time.sleep(0.5)

    def settle(self):
        """Let scan counters flush, then check twice: anything that was going to fire has."""
        time.sleep(1.5)
        self.check()
        self.check()

    def run(self, dsn, *statements, autocommit=True, **connect_kwargs):
        """Run statements on a fresh connection; returns the last statement's rows (if any)."""
        rows = None
        with psycopg.connect(dsn, autocommit=autocommit, **connect_kwargs) as c:
            for st in statements:
                if isinstance(st, str) and st.upper().startswith("COPY "):
                    with c.cursor().copy(st) as copy:
                        rows = list(copy.rows())
                    continue
                cur = c.execute(st)
                rows = cur.fetchall() if cur.description else None
        return rows


@pytest.fixture
def env(tmp_path, monkeypatch):
    """A fresh database with a small app schema, an attacker role, and `ff init` run."""
    if not DSN:
        pytest.skip("FALSEFLEUR_TEST_DSN not set")
    suffix = secrets.token_hex(4)
    dbname, attacker, password = f"ff_test_{suffix}", f"ff_attacker_{suffix}", secrets.token_hex(8)
    monkeypatch.setattr(state_mod, "STATE_FILE", str(tmp_path / "state.json"))
    monkeypatch.delenv("FALSEFLEUR_WEBHOOK", raising=False)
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
            try:
                c.execute("CREATE EXTENSION pg_stat_statements")
                c.execute("SELECT 1 FROM pg_stat_statements LIMIT 1")
                pgss = True
            except psycopg.Error:
                pgss = False
            c.execute(
                "CREATE TABLE users(id serial PRIMARY KEY, email text, full_name text, password_hash text, "
                "api_key text, is_admin boolean, created_at timestamptz DEFAULT now())"
            )
            c.execute("CREATE TABLE orders(id serial PRIMARY KEY, user_id int, amount_cents int)")
            c.execute("INSERT INTO users(email, full_name, password_hash, api_key, is_admin) "
                      "VALUES ('a@x.test', 'A Person', 'h', 'k', false)")
            c.execute(sql.SQL("GRANT SELECT ON users, orders TO {}").format(sql.Identifier(attacker)))
        cli.cmd_init(owner_dsn)
        fired.clear()
        yield Env(owner_dsn, attacker_dsn, attacker, fired, pgss)
    finally:
        with psycopg.connect(DSN, autocommit=True) as admin:
            admin.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(dbname)))
            admin.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(attacker)))
