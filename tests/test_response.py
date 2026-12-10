"""The response coach.

Pure-function tests of the advice/plan builder (including SQL escaping and
injection safety), the live-alert headline, plus a DB-backed test that
`ff respond` briefs a real logged alert.
"""
from psycopg import sql

from falsefleur import alerts, cli, response


def _runs(plan):
    return "\n".join(s["run"] or "" for s in plan["steps"])


# ---- DECOY_READ advice + escaping ----

def test_decoy_read_fills_attribution():
    plan = response.advice("DECOY_READ", {"db_user": "scout", "db_role": "scout", "client_addr": "10.0.0.5"})
    assert plan["severity"] == "high"
    runs = _runs(plan)
    assert 'ALTER ROLE "scout" NOLOGIN' in runs
    assert "usename = 'scout'" in runs
    assert "client_addr = '10.0.0.5'" in runs
    assert "pg_terminate_backend" in runs


def test_decoy_read_quotes_hostile_identifiers():
    # a role name with a double quote / apostrophe must stay safely quoted
    plan = response.advice("DECOY_READ", {"db_user": 'ro"ot', "db_role": "o'brien"})
    runs = _runs(plan)
    assert 'ALTER ROLE "ro""ot" NOLOGIN' in runs          # identifier: the " is doubled
    assert "usename = 'ro\"ot'" in runs                     # literal: a " needs no escaping
    assert "grantee = 'o''brien'" in runs                   # literal: the ' is doubled


def test_decoy_read_ignores_non_ip_client_addr():
    plan = response.advice("DECOY_READ", {"db_user": "scout", "client_addr": "not-an-ip; DROP"})
    runs = _runs(plan)
    assert "AND client_addr =" not in runs                  # only a valid IP is used in the filter
    assert "DROP" not in runs


def test_decoy_read_never_interpolates_app_name():
    evil = "x'; DROP TABLE users; --"
    plan = response.advice("DECOY_READ", {"db_user": "scout", "app_name": evil})
    assert evil not in _runs(plan)                          # attacker free-text never enters a command


def test_decoy_read_without_attribution():
    plan = response.advice("DECOY_READ", {})
    assert plan["severity"] == "high"
    assert len(plan["steps"]) == 1
    assert "no attribution" in plan["steps"][0]["do"]
    assert "pg_stat_activity" in plan["steps"][0]["run"]


# ---- DECOY_READ: never blindly disable a superuser or falsefleur's own role ----

def test_decoy_read_superuser_warns_instead_of_blind_nologin():
    plan = response.advice("DECOY_READ", {"db_user": "postgres", "db_user_is_superuser": True})
    runs, dos = _runs(plan), " ".join(s["do"] for s in plan["steps"])
    assert "NOLOGIN" not in runs                     # must not tell you to lock out a superuser
    assert "SUPERUSER" in dos and "CAUTION" in dos
    assert 'ALTER ROLE "postgres" PASSWORD' in runs  # rotate instead of lock out
    assert "do not lock out" in runs


def test_decoy_read_self_role_warns_about_blinding_monitor():
    plan = response.advice("DECOY_READ", {"db_user": "ff_role", "db_user_is_self": True})
    runs, dos = _runs(plan), " ".join(s["do"] for s in plan["steps"])
    assert "NOLOGIN" not in runs
    assert "blind this monitor" in dos
    assert "falsefleur itself connects as" in dos


def test_decoy_read_superuser_and_self_names_both():
    plan = response.advice("DECOY_READ",
                           {"db_user": "postgres", "db_user_is_superuser": True, "db_user_is_self": True})
    dos = " ".join(s["do"] for s in plan["steps"])
    assert "SUPERUSER" in dos and "falsefleur itself connects as" in dos


def test_decoy_read_ordinary_role_keeps_nologin():
    # Regression: a normal app role is still told to disable + rotate.
    plan = response.advice("DECOY_READ",
                           {"db_user": "app", "db_user_is_superuser": False, "db_user_is_self": False})
    assert 'ALTER ROLE "app" NOLOGIN' in _runs(plan)


# ---- other kinds ----

def test_credential_use_advice():
    plan = response.advice("DECOY_CREDENTIAL_USE", {})
    assert plan["severity"] == "high"
    assert "fake" in plan["meaning"]
    assert plan["steps"][0]["do"].startswith("Rotate")


def test_new_shape_advice_shows_shape_and_learning_mode():
    plan = response.advice("NEW_QUERY_SHAPE", {"detail": "SELECT password_hash FROM users"})
    assert plan["severity"] == "medium"
    assert "SELECT password_hash FROM users" in plan["steps"][0]["do"]
    assert "ff init" in _runs(plan)


def test_tampered_is_critical():
    plan = response.advice("DECOY_TAMPERED", {})
    assert plan["severity"] == "critical"
    assert "pg_roles" in _runs(plan)


def test_unknown_kind_is_info_with_no_steps():
    plan = response.advice("SOMETHING_ELSE", {})
    assert plan["severity"] == "info"
    assert plan["steps"] == []


# ---- presentation helpers ----

def test_headline_points_to_respond():
    plan = response.advice("DECOY_READ", {"db_user": "scout"})
    h = response.headline(plan)
    assert h.startswith("[high]") and "ff respond" in h


def test_format_plan_includes_meaning_and_commands():
    text = response.format_plan(response.advice("DECOY_READ", {"db_user": "scout"}), indent="  ")
    assert "what it means:" in text
    assert "pg_terminate_backend" in text
    assert "\n       " in text  # run commands are further indented


def test_severity_order_ranks_critical_first():
    order = response.SEVERITY_ORDER
    assert order["critical"] < order["high"] < order["medium"] < order["info"]


# ---- live alert console headline ----

def test_alert_prints_headline(monkeypatch, capsys):
    monkeypatch.delenv("FALSEFLEUR_WEBHOOK", raising=False)
    alerts.alert("DECOY_READ", "a decoy was read", extra={"db_user": "scout"})
    out = capsys.readouterr().out
    assert "DECOY_READ" in out and "[high]" in out and "ff respond" in out


def test_alert_console_output_is_pure_ascii(monkeypatch, capsys):
    # A legacy console (Windows cp1252) raises UnicodeEncodeError on non-ASCII, which
    # would crash `check`/`watch` the instant an alert fires. Regression: the live
    # alert line once printed a literal arrow. Keep the structural output ASCII.
    monkeypatch.delenv("FALSEFLEUR_WEBHOOK", raising=False)
    alerts.alert("DECOY_READ", "a decoy was read", extra={"db_user": "scout"})
    out = capsys.readouterr().out
    out.encode("ascii")  # must not raise
    assert "-> " in out  # the headline prefix is ASCII, not a unicode arrow


def test_headline_truncation_stays_ascii():
    # The long-line truncation once used a unicode ellipsis; it must be ASCII too.
    plan = {"severity": "high", "meaning": "m", "steps": [{"do": "z" * 200, "run": None}]}
    h = response.headline(plan)
    h.encode("ascii")  # must not raise
    assert h.endswith("...  (run 'ff respond' for the full plan)")


# ---- DB-backed: ff respond over the live alert log ----

def test_respond_is_quiet_when_nothing_fired(env, capsys):
    cli.cmd_respond(env.owner)
    assert "Nothing to respond to" in capsys.readouterr().out


def test_respond_briefs_a_real_decoy_read(env, capsys):
    # read the lure as the attacker, then let the read be logged
    env.run(env.attacker, sql.SQL("SELECT * FROM {}").format(env.lure))
    env.check_until("DECOY_READ")
    cli.cmd_respond(env.owner)
    out = capsys.readouterr().out
    assert "DECOY_READ" in out
    assert "pg_terminate_backend" in out
    assert env.attacker_role in out          # the plan names the role to lock/rotate


def test_respond_tells_you_to_disable_an_ordinary_attacker_role(env, capsys):
    # The attacker is a plain LOGIN role (not a superuser, not ff's own role):
    # the ordinary "disable the login" remediation still applies.
    env.run(env.attacker, sql.SQL("SELECT * FROM {}").format(env.lure))
    env.check_until("DECOY_READ")
    cli.cmd_respond(env.owner)
    out = capsys.readouterr().out
    assert f'ALTER ROLE "{env.attacker_role}" NOLOGIN' in out


def test_respond_wont_tell_you_to_lock_out_a_superuser(env, capsys):
    # Here the owner is both a superuser and the role ff connects as. A decoy read
    # attributed to it must warn, not blindly recommend NOLOGIN (which could lock
    # the operator out of the database / blind the monitor).
    env.run(env.owner, sql.SQL("SELECT * FROM {}").format(env.lure))
    env.check_until("DECOY_READ")
    cli.cmd_respond(env.owner)
    out = capsys.readouterr().out
    assert "CAUTION" in out and "SUPERUSER" in out
    # the runnable disable command is gone; "NOLOGIN" survives only in the warning
    # prose ("Do NOT run NOLOGIN until ...")
    assert "ALTER ROLE" in out and "NOLOGIN;" not in out
    assert "rotate" in out.lower()
