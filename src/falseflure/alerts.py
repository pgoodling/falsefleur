"""Alert delivery: console always; optional JSON webhook via FALSEFLURE_WEBHOOK."""
import datetime
import json
import os
import urllib.request


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def alert(kind, detail, source=""):
    """Emit an alert to the console (red) and, if configured, a webhook."""
    line = f"[ALERT] {now()}  {kind}: {detail}" + (f"  (source: {source})" if source else "")
    print("\033[91m" + line + "\033[0m")
    hook = os.environ.get("FALSEFLURE_WEBHOOK")
    if hook:
        try:
            data = json.dumps({"kind": kind, "detail": detail, "source": source, "at": now()}).encode()
            req = urllib.request.Request(hook, data=data, headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=5)
            print("        (posted to webhook)")
        except Exception as e:  # noqa: BLE001 - alerting must never crash the monitor
            print(f"        (webhook failed: {e})")
