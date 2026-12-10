"""Alert delivery: console always; optional webhook via FALSEFLEUR_WEBHOOK.

The webhook URL is auto-detected so notifications are turnkey:
  * a Slack incoming-webhook URL (hooks.slack.com/...) gets a formatted Slack
    message,
  * a Discord webhook URL (discord.com/api/webhooks/...) gets a Discord embed,
  * any other URL gets the raw JSON payload (attribution + full remediation
    plan) for a custom receiver -- unchanged, backward compatible.

Only the console output is constrained to ASCII (a legacy code page can crash
the monitor on an unencodable character). Webhook payloads are JSON sent over
HTTP, never printed, so they may carry emoji and other Unicode freely.

Attacker-influenced text (a role name, a query shape) can reach a destination,
so each formatter neutralizes it for that destination: Slack text is escaped
(`&`, `<`, `>`), and Discord disables every mention, so a crafted `@everyone`
in an alert detail cannot mass-ping a channel.
"""
import datetime
import json
import os
import urllib.request

from . import response


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


# severity -> a leading glyph (Slack/Discord title) and an embed color (Discord)
_SEV_EMOJI = {"critical": "\U0001F6A8", "high": "\U0001F534", "medium": "\U0001F7E0", "info": "\U0001F535"}
_SEV_COLOR = {"critical": 0xB00020, "high": 0xD32F2F, "medium": 0xF57C00, "info": 0x1976D2}


def webhook_kind(url):
    """Classify a webhook URL as 'slack', 'discord', or 'generic'."""
    u = (url or "").lower()
    if "hooks.slack.com/" in u:
        return "slack"
    if "discord.com/api/webhooks/" in u or "discordapp.com/api/webhooks/" in u:
        return "discord"
    return "generic"


def _first_action(plan):
    """The first remediation step's headline line, if any (for a one-line hint)."""
    steps = plan.get("steps") or []
    return steps[0]["do"].splitlines()[0] if steps else ""


def _title(kind, severity):
    return f"{_SEV_EMOJI.get(severity, '')} falsefleur: {kind} [{severity.upper()}]".strip()


def _slack_escape(s):
    """Escape text for Slack mrkdwn so attacker content can't inject links/markup."""
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _slack_payload(kind, detail, source, plan):
    sev = plan["severity"]
    title = _title(kind, sev)
    blocks = [
        {"type": "section", "text": {"type": "mrkdwn", "text": f"*{_slack_escape(title)}*"}},
        {"type": "section", "text": {"type": "mrkdwn", "text": _slack_escape(detail)[:1000] or "(no detail)"}},
    ]
    if source:
        blocks.append({"type": "context",
                       "elements": [{"type": "mrkdwn", "text": _slack_escape(source)[:500]}]})
    action = _first_action(plan)
    if action:
        blocks.append({"type": "context", "elements": [
            {"type": "mrkdwn", "text": _slack_escape(action)[:500] + "  — run `ff respond` for the full plan"}]})
    # `text` is the notification fallback shown in the sidebar / push.
    return {"text": _slack_escape(title), "blocks": blocks}


def _discord_payload(kind, detail, source, plan):
    sev = plan["severity"]
    fields = []
    if source:
        fields.append({"name": "source", "value": str(source)[:1024], "inline": False})
    action = _first_action(plan)
    if action:
        fields.append({"name": "first step",
                       "value": (action[:900] + "\n*run `ff respond` for the full plan*")})
    embed = {"title": _title(kind, sev)[:256], "description": str(detail)[:2000],
             "color": _SEV_COLOR.get(sev, 0x777777)}
    if fields:
        embed["fields"] = fields
    # parse: [] disables @everyone/@here/role/user mentions from any field.
    return {"embeds": [embed], "allowed_mentions": {"parse": []}}


def _generic_payload(kind, detail, source, plan, extra):
    payload = {"kind": kind, "detail": detail, "source": source, "at": now(),
               "severity": plan["severity"], "response": plan}
    payload.update(extra or {})
    return payload


def _post_webhook(hook, kind, detail, source, plan, extra):
    dest = webhook_kind(hook)
    try:
        if dest == "slack":
            payload = _slack_payload(kind, detail, source, plan)
        elif dest == "discord":
            payload = _discord_payload(kind, detail, source, plan)
        else:
            payload = _generic_payload(kind, detail, source, plan, extra)
        data = json.dumps(payload).encode()
        req = urllib.request.Request(hook, data=data, headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=5)
        print(f"        (posted to {dest})" if dest != "generic" else "        (posted to webhook)")
    except Exception as e:  # noqa: BLE001 - alerting must never crash the monitor
        print(f"        (webhook failed: {e})")


def alert(kind, detail, source="", extra=None):
    """Emit an alert to the console (red) and, if configured, a webhook.

    `extra` is a dict of structured fields (e.g. attribution) merged into the
    generic webhook JSON. A remediation plan (the response coach) is derived from
    the kind and attribution: a one-line headline on the console, the full plan in
    the generic JSON, and a one-line hint in the Slack/Discord message.
    """
    line = f"[ALERT] {now()}  {kind}: {detail}" + (f"  (source: {source})" if source else "")
    print("\033[91m" + line + "\033[0m")
    plan = response.advice(kind, extra)
    if plan["steps"]:
        print("        -> " + response.headline(plan))
    hook = os.environ.get("FALSEFLEUR_WEBHOOK")
    if hook:
        _post_webhook(hook, kind, detail, source, plan, extra)
