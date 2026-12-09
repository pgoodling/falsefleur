"""Unit tests for the `ff watch` loop.

No database: `cmd_check` is stubbed, so these run anywhere and exercise the loop's
own behaviour -- gating, iteration, error resilience, interval clamping, heartbeat.
"""
import pytest

from falsefleur import cli


@pytest.fixture(autouse=True)
def _no_real_sleep(monkeypatch):
    # keep the loop's pacing from actually sleeping during tests
    monkeypatch.setattr(cli.time, "sleep", lambda _s: None)


def test_watch_requires_init(monkeypatch, capsys):
    monkeypatch.setattr(cli, "load_state", lambda: {})
    called = []
    monkeypatch.setattr(cli, "cmd_check", lambda *a, **k: called.append(1))
    cli.cmd_watch("postgresql://x", interval=1)
    assert called == []
    assert "Not initialized" in capsys.readouterr().out


def test_watch_requires_schema(monkeypatch, capsys):
    # state from an older version with no schema key should not start the loop
    monkeypatch.setattr(cli, "load_state", lambda: {"decoy_fn": "f"})
    called = []
    monkeypatch.setattr(cli, "cmd_check", lambda *a, **k: called.append(1))
    cli.cmd_watch("postgresql://x", interval=1)
    assert called == []
    assert "Not initialized" in capsys.readouterr().out


def test_watch_loops_until_interrupt(monkeypatch, capsys):
    monkeypatch.setattr(cli, "load_state", lambda: {"schema": "_s", "decoy_table": "lure"})
    n = {"i": 0}

    def fake_check(conn, quiet=False):
        assert quiet is True           # the loop must suppress the per-tick [ok] line
        n["i"] += 1
        if n["i"] >= 3:
            raise KeyboardInterrupt     # simulate Ctrl-C on the 3rd tick
        return 0

    monkeypatch.setattr(cli, "cmd_check", fake_check)
    cli.cmd_watch("postgresql://x", interval=1)
    out = capsys.readouterr().out
    assert n["i"] == 3
    assert "monitoring" in out and "stopped" in out


def test_watch_survives_transient_error(monkeypatch, capsys):
    """A database blip must not kill monitoring -- it logs and retries."""
    monkeypatch.setattr(cli, "load_state", lambda: {"schema": "_s", "decoy_table": "lure"})
    calls = {"n": 0}

    def fake_check(conn, quiet=False):
        calls["n"] += 1
        if calls["n"] <= 2:
            raise RuntimeError(f"db gone #{calls['n']}")
        raise KeyboardInterrupt         # stop on the 3rd tick

    monkeypatch.setattr(cli, "cmd_check", fake_check)
    cli.cmd_watch("postgresql://x", interval=1)
    out = capsys.readouterr().out
    assert calls["n"] == 3              # two errors survived, loop kept going
    assert out.count("check failed") == 2
    assert "db gone #1" in out
    assert "stopped" in out


def test_watch_clamps_interval(monkeypatch, capsys):
    monkeypatch.setattr(cli, "load_state", lambda: {"schema": "_s", "decoy_table": "lure"})

    def fake_check(conn, quiet=False):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "cmd_check", fake_check)
    cli.cmd_watch("postgresql://x", interval=0)   # below the floor
    assert "every 1s" in capsys.readouterr().out  # clamped up to 1s


def test_watch_prints_heartbeat_when_quiet(monkeypatch, capsys):
    """After a long quiet stretch the loop prints a 'still alive' line."""
    monkeypatch.setattr(cli, "load_state", lambda: {"schema": "_s", "decoy_table": "lure"})
    clock = {"v": 0.0}
    monkeypatch.setattr(cli.time, "monotonic", lambda: clock["v"])
    n = {"i": 0}

    def fake_check(conn, quiet=False):
        n["i"] += 1
        clock["v"] += 1000.0            # jump past the heartbeat window each tick
        if n["i"] >= 2:
            raise KeyboardInterrupt
        return 0                         # quiet tick -> should trigger a heartbeat

    monkeypatch.setattr(cli, "cmd_check", fake_check)
    cli.cmd_watch("postgresql://x", interval=1)
    assert "alive;" in capsys.readouterr().out
