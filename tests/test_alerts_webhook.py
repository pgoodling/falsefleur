"""Webhook delivery: Slack/Discord auto-formatting, injection safety, `ff test-alert`.

No database needed -- urllib is monkeypatched to capture what would be POSTed.
"""
import json

import pytest

from falsefleur import alerts, cli


@pytest.fixture
def capture(monkeypatch):
    """Capture the JSON body (and URL) of the next webhook POST instead of sending."""
    sent = {}

    def fake_urlopen(req, timeout=None):
        sent["url"] = req.full_url
        sent["body"] = json.loads(req.data.decode("utf-8"))
        return object()  # the caller ignores the response

    monkeypatch.setattr(alerts.urllib.request, "urlopen", fake_urlopen)
    return sent


def test_webhook_kind_detection():
    assert alerts.webhook_kind("https://hooks.slack.com/services/T/B/x") == "slack"
    assert alerts.webhook_kind("https://discord.com/api/webhooks/1/abc") == "discord"
    assert alerts.webhook_kind("https://discordapp.com/api/webhooks/1/abc") == "discord"
    assert alerts.webhook_kind("https://example.com/hook") == "generic"
    assert alerts.webhook_kind("") == "generic"


def test_slack_payload_shape_and_escaping(monkeypatch, capture, capsys):
    monkeypatch.setenv("FALSEFLEUR_WEBHOOK", "https://hooks.slack.com/services/T/B/x")
    alerts.alert("DECOY_READ", "read of <users> & co", source="user=scout", extra={"db_user": "scout"})
    body = capture["body"]
    assert body["text"] and "blocks" in body
    blob = json.dumps(body)
    assert "DECOY_READ" in blob and "[HIGH]" in blob
    assert "&lt;users&gt;" in blob and "&amp;" in blob  # escaped for Slack mrkdwn ...
    assert "<users>" not in blob                         # ... so no raw link/markup injection
    assert "ff respond" in blob                          # one-line remediation hint included
    assert "(posted to slack)" in capsys.readouterr().out


def test_discord_payload_colors_and_disables_mentions(monkeypatch, capture, capsys):
    monkeypatch.setenv("FALSEFLEUR_WEBHOOK", "https://discord.com/api/webhooks/1/abc")
    alerts.alert("ERROR_SPIKE", "rollback spike @everyone", source="", extra={})
    body = capture["body"]
    assert body["allowed_mentions"] == {"parse": []}     # a crafted @everyone cannot ping
    embed = body["embeds"][0]
    assert embed["color"] == alerts._SEV_COLOR["medium"]
    assert "ERROR_SPIKE" in embed["title"]
    assert "@everyone" in embed["description"]            # shown as text, but neutered by allowed_mentions
    assert "(posted to discord)" in capsys.readouterr().out


def test_generic_payload_is_backward_compatible(monkeypatch, capture):
    monkeypatch.setenv("FALSEFLEUR_WEBHOOK", "https://example.com/hook")
    alerts.alert("DECOY_READ", "d", source="s", extra={"db_user": "scout", "count": 2})
    body = capture["body"]
    assert body["kind"] == "DECOY_READ" and body["detail"] == "d" and body["source"] == "s"
    assert body["severity"] == "high" and "response" in body
    assert body["db_user"] == "scout" and body["count"] == 2   # extra fields still merged in


def test_alert_without_webhook_posts_nothing(monkeypatch, capture):
    monkeypatch.delenv("FALSEFLEUR_WEBHOOK", raising=False)
    alerts.alert("DECOY_READ", "d", extra={})
    assert capture == {}


def test_test_alert_without_webhook_guides_and_exits_nonzero(monkeypatch, capsys):
    monkeypatch.delenv("FALSEFLEUR_WEBHOOK", raising=False)
    assert cli.cmd_test_alert() == 1
    assert "No webhook configured" in capsys.readouterr().out


def test_test_alert_posts_when_configured(monkeypatch, capture):
    monkeypatch.setenv("FALSEFLEUR_WEBHOOK", "https://hooks.slack.com/services/T/B/x")
    assert cli.cmd_test_alert() == 0
    assert capture["url"].startswith("https://hooks.slack.com/")
    assert "wired" in json.dumps(capture["body"])
