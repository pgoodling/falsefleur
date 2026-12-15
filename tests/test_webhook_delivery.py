"""Webhook delivery that must never break the monitor, and real-alert -> webhook flow."""
import json
import urllib.error

from psycopg import sql

from falsefleur import alerts, cli


def test_webhook_failure_never_raises_and_is_reported(monkeypatch, capsys):
    def boom(req, timeout=None):
        raise urllib.error.URLError("connection refused")
    monkeypatch.setattr(alerts.urllib.request, "urlopen", boom)
    monkeypatch.setenv("FALSEFLEUR_WEBHOOK", "https://example.com/hook")
    alerts.alert("DECOY_READ", "d", source="s", extra={})  # must not raise
    out = capsys.readouterr().out
    assert "DECOY_READ" in out                 # the console alert still printed
    assert "webhook failed" in out and "connection refused" in out


def test_webhook_times_out_instead_of_hanging_the_monitor(monkeypatch):
    seen = {}
    def fake(req, timeout=None):
        seen["timeout"] = timeout
    monkeypatch.setattr(alerts.urllib.request, "urlopen", fake)
    monkeypatch.setenv("FALSEFLEUR_WEBHOOK", "https://example.com/hook")
    alerts.alert("TEST", "d")
    assert seen["timeout"] is not None and seen["timeout"] <= 10


def test_test_alert_survives_a_dead_webhook(monkeypatch, capsys):
    def boom(req, timeout=None):
        raise OSError("network unreachable")
    monkeypatch.setattr(alerts.urllib.request, "urlopen", boom)
    monkeypatch.setenv("FALSEFLEUR_WEBHOOK", "https://hooks.slack.com/services/T/B/x")
    assert cli.cmd_test_alert() == 0
    assert "webhook failed" in capsys.readouterr().out


def test_real_decoy_read_reaches_the_webhook_with_attribution_and_plan(env, monkeypatch):
    sent = []
    monkeypatch.setattr(cli, "alert", alerts.alert)  # undo the fixture's capture: use the real sender
    monkeypatch.setattr(alerts.urllib.request, "urlopen",
                        lambda req, timeout=None: sent.append(json.loads(req.data.decode())))
    monkeypatch.setenv("FALSEFLEUR_WEBHOOK", "https://example.com/hook")
    env.run(env.attacker, sql.SQL("SELECT * FROM {}").format(env.lure), application_name="sqlmap")
    env.check()
    (body,) = [b for b in sent if b["kind"] == "DECOY_READ"]
    assert body["db_user"] == env.attacker_role and body["app_name"] == "sqlmap"
    assert body["severity"] == "high" and body["response"]["steps"]
    assert body["count"] == 1
