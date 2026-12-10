"""Alert delivery: console always; optional JSON webhook via FALSEFLEUR_WEBHOOK."""
import datetime
import json
import os
import urllib.request

from . import response


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def alert(kind, detail, source="", extra=None):
    """Emit an alert to the console (red) and, if configured, a webhook.

    `extra` is a dict of structured fields (e.g. attribution) merged into the
    webhook JSON. A remediation plan (the response coach) is derived from the kind
    and attribution: a one-line headline on the console, the full plan in the JSON.
    """
    line = f"[ALERT] {now()}  {kind}: {detail}" + (f"  (source: {source})" if source else "")
    print("\033[91m" + line + "\033[0m")
    plan = response.advice(kind, extra)
    if plan["steps"]:
        print("        -> " + response.headline(plan))
    hook = os.environ.get("FALSEFLEUR_WEBHOOK")
    if hook:
        try:
            payload = {"kind": kind, "detail": detail, "source": source, "at": now(),
                       "severity": plan["severity"], "response": plan}
            payload.update(extra or {})
            data = json.dumps(payload).encode()
            req = urllib.request.Request(hook, data=data, headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=5)
            print("        (posted to webhook)")
        except Exception as e:  # noqa: BLE001 - alerting must never crash the monitor
            print(f"        (webhook failed: {e})")
