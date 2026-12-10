"""Friendly connection errors: a bad DSN gives a clean message, not a traceback.

A mistyped host/port/user/password is the most common first-run mistake. It must
surface as a one-line explanation (and exit non-zero), never as psycopg's raw
OperationalError traceback -- and the password must never appear in the message.
"""
import pytest

from falsefleur import cli

# Port 59999 on loopback is almost always closed -> connection refused immediately.
BAD = "postgresql://ff_user:sup3r_secret_pw@127.0.0.1:59999/nope"


def test_connect_raises_friendly_connecterror():
    with pytest.raises(cli.ConnectError) as ei:
        cli.connect(BAD)
    msg = str(ei.value)
    assert "Could not connect to Postgres at 127.0.0.1:59999/nope" in msg
    assert "sup3r_secret_pw" not in msg   # never leak the password
    assert "ff_user" not in msg           # sanitized target drops the credentials
    assert "Traceback" not in msg


def test_main_prints_friendly_message_and_exits_nonzero(capsys):
    # `init` connects immediately (no state gate), so it exercises connect().
    code = cli.main(["init", BAD])
    err = capsys.readouterr().err
    assert code == 1
    assert "Could not connect to Postgres" in err
    assert "sup3r_secret_pw" not in err
