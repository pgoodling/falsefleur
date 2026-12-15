"""`ff init`, `ff demo`, `ff status` and `main()` dispatch against a real Postgres."""
import json

import pytest
from psycopg import sql

from falsefleur import cli


def test_demo_fires_the_three_signals_it_promises(env, capsys):
    # The first-run experience: one `ff demo` must show a decoy read, and (with
    # pg_stat_statements) a new query shape and an error spike.
    cli.cmd_demo(env.owner)
    out = capsys.readouterr().out
    assert "attacker>" in out and "alert(s) fired" in out
    kinds = {a["kind"] for a in env.fired}
    assert "DECOY_READ" in kinds
    assert "ERROR_SPIKE" in kinds
    if env.pgss:
        assert "NEW_QUERY_SHAPE" in kinds


def test_demo_and_status_before_init_say_so(tmp_path, monkeypatch, capsys):
    from falsefleur import state as state_mod
    monkeypatch.setattr(state_mod, "STATE_FILE", str(tmp_path / "missing.json"))
    cli.cmd_demo("postgresql://unused")
    cli.cmd_status("postgresql://unused")
    cli.cmd_check("postgresql://unused")
    out = capsys.readouterr().out
    assert out.count("Not initialized") == 3


def test_status_shows_state_and_alert_count_without_dumping_shapes(env, capsys):
    env.run(env.owner, sql.SQL("SELECT * FROM {}").format(env.lure))
    env.check()
    capsys.readouterr()
    cli.cmd_status(env.owner)
    out = capsys.readouterr().out
    shown = json.loads(out[: out.index("\n\nalerts recorded")])
    assert shown["decoy_table"] == env.state["decoy_table"]
    if env.pgss:
        assert shown["learned_shapes"].startswith("<") and shown["learned_shapes"].endswith("shapes>")
    assert "alerts recorded so far: " in out
    assert int(out.rsplit(": ", 1)[1]) >= 2  # INIT row + the decoy read


def test_init_records_sensitivity_and_baselines(env):
    cli.main(["init", env.owner, "--sensitivity", "high"])
    st = env.state
    assert st["error_sensitivity"] == "high"
    assert st["decoy_table"] and st["protected_table"] == "users"
    assert st["tamper_reported"] == [] and st["decoy_reads_pending"] == 0


def test_reinit_keeps_schema_and_does_not_lose_unreported_reads(env):
    schema_before = env.schema
    env.run(env.attacker, sql.SQL("SELECT * FROM {}").format(env.lure))
    cli.cmd_init(env.owner)  # re-init before any check ran
    assert env.schema == schema_before
    (a,) = env.of_kind("DECOY_READ")
    assert a["extra"]["db_user"] == env.attacker_role
    # the rebuilt decoy is clean: nothing fires on the next check
    env.fired.clear()
    env.settle()
    assert env.fired == []


def test_main_dispatches_check_and_respond(env, capsys):
    assert cli.main(["check", env.owner]) == 0
    assert "no intrusion signals" in capsys.readouterr().out
    assert cli.main(["respond", env.owner]) == 0
    assert "Nothing to respond to" in capsys.readouterr().out
    env.run(env.attacker, sql.SQL("SELECT * FROM {}").format(env.lure))
    cli.cmd_check(env.owner, quiet=True)
    assert cli.main(["respond", env.owner, "--limit", "5"]) == 0
    assert "falsefleur response briefing" in capsys.readouterr().out


def test_check_with_no_pending_signals_is_quiet_across_repeats(env):
    for _ in range(3):
        assert env.check() == 0
