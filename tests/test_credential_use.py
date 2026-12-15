"""DECOY_CREDENTIAL_USE (mechanism C): a planted decoy credential surfacing in a query.

Detection reads pg_stat_statements, which keeps the text of utility statements and
comments verbatim but replaces literals in ordinary SELECT/INSERT/UPDATE with $n.
"""
import pytest


def _use_key_in_session(env, key):
    # SET is a utility statement, so pg_stat_statements stores its text unnormalized.
    env.run(env.attacker, f"SET application_name = '{key}'")


@pytest.fixture
def pgss_env(env):
    if not env.pgss:
        pytest.skip("pg_stat_statements not available")
    return env


def test_decoy_credentials_are_planted_and_remembered(env):
    keys = env.state["decoy_keys"]
    assert keys and all(len(k) >= 16 for k in keys)
    assert len(set(keys)) == len(keys)


def test_using_a_decoy_credential_fires_credential_use(pgss_env):
    env = pgss_env
    key = env.state["decoy_keys"][0]
    _use_key_in_session(env, key)
    env.check()
    (a,) = env.of_kind("DECOY_CREDENTIAL_USE")
    assert key[:16] in a["detail"]
    assert key not in a["detail"]  # only the prefix is echoed into alerts and webhooks
    # and it is recorded in the alert log, so `ff respond` can brief it later
    kinds = [r[0] for r in env.run(env.owner, f'SELECT kind FROM "{env.schema}".alerts')]
    assert "DECOY_CREDENTIAL_USE" in kinds


def test_normal_traffic_never_fires_credential_use(pgss_env):
    env = pgss_env
    env.run(env.owner, "SELECT * FROM users", "SELECT * FROM orders WHERE id = 1")
    env.settle()
    assert env.of_kind("DECOY_CREDENTIAL_USE") == []


def test_credential_use_is_briefed_by_respond(pgss_env, capsys):
    from falsefleur import cli
    env = pgss_env
    _use_key_in_session(env, env.state["decoy_keys"][0])
    env.check()
    cli.cmd_respond(env.owner)
    assert "DECOY_CREDENTIAL_USE" in capsys.readouterr().out


def test_credential_use_alerts_once_not_on_every_check(pgss_env):
    env = pgss_env
    _use_key_in_session(env, env.state["decoy_keys"][0])
    env.check()
    env.check()
    env.check()
    assert len(env.of_kind("DECOY_CREDENTIAL_USE")) == 1


@pytest.mark.xfail(strict=True, reason=(
    "BUG/LIMITATION: pg_stat_statements normalizes literals, so the realistic attack "
    "(WHERE api_key = '<stolen key>') is never seen by credential_seen(); only keys in "
    "utility statements or comments are caught."))
def test_stolen_key_used_in_an_ordinary_select_is_detected(pgss_env):
    env = pgss_env
    key = env.state["decoy_keys"][0]
    env.run(env.attacker, f"SELECT * FROM users WHERE api_key = '{key}'")
    env.check()
    assert env.of_kind("DECOY_CREDENTIAL_USE")


def test_credential_use_rearms_after_pgss_reset(pgss_env):
    env = pgss_env
    key = env.state["decoy_keys"][0]
    _use_key_in_session(env, key)
    env.check()
    assert len(env.of_kind("DECOY_CREDENTIAL_USE")) == 1
    env.run(env.owner, "SELECT pg_stat_statements_reset()")
    env.check()  # row is gone: nothing new, and the key is re-armed
    assert len(env.of_kind("DECOY_CREDENTIAL_USE")) == 1
    assert env.state["alerted_keys"] == []
    _use_key_in_session(env, key)
    env.check()
    assert len(env.of_kind("DECOY_CREDENTIAL_USE")) == 2


def test_each_decoy_key_alerts_once(pgss_env):
    env = pgss_env
    keys = env.state["decoy_keys"]
    if len(keys) < 2:
        pytest.skip("fewer than 2 decoy keys planted")
    for key in keys[:2]:
        _use_key_in_session(env, key)
    env.check()
    env.check()
    env.check()
    alerts = env.of_kind("DECOY_CREDENTIAL_USE")
    assert len(alerts) == 2
    for key in keys[:2]:
        assert sum(key[:16] in a["detail"] for a in alerts) == 1


def test_state_file_without_alerted_keys_still_works(pgss_env):
    from falsefleur import state as state_mod
    env = pgss_env
    _use_key_in_session(env, env.state["decoy_keys"][0])
    st = env.state
    st.pop("alerted_keys")  # a state file written before the fix
    state_mod.save_state(st)
    env.check()
    env.check()
    env.check()
    assert len(env.of_kind("DECOY_CREDENTIAL_USE")) == 1


def test_init_resets_alerted_keys(pgss_env):
    from falsefleur import cli
    env = pgss_env
    _use_key_in_session(env, env.state["decoy_keys"][0])
    env.check()
    assert env.state["alerted_keys"]
    cli.cmd_init(env.owner)
    assert env.state["alerted_keys"] == []
