"""falsefleur command-line interface:  ff <command> <conn>

Commands:
  init   <conn>   Read schema, auto-place a decoy + decoy credential, capture
                  the decoy-read baseline and the query-shape baseline.
  check  <conn>   Detect decoy reads, tampering, decoy-credential use, and new
                  query shapes (one point-in-time scan).
  watch   <conn>  Run check continuously (production mode): the resilient loop
                  that actually surfaces intrusions. Stops on Ctrl-C/SIGTERM.
  respond <conn>  Turn recent alerts into a prioritized remediation briefing.
  demo    <conn>  Simulate an attacker touching the decoy, then run check.
  status  <conn>  Show what is installed.
  test-alert      Send a test alert to FALSEFLEUR_WEBHOOK (check Slack/Discord wiring).

<conn> is a Postgres URL, e.g. postgresql://user:pass@host:5432/dbname
"""
import argparse
import json
import os
import signal
import sys
import time

import psycopg
from psycopg import sql

from . import __version__, monitor, response
from .alerts import alert, now, webhook_kind
from .decoy import create_decoy, drop_decoys
from .schema import column_types, score_tables
from .state import load_state, save_state
from . import state as state_mod


class ConnectError(Exception):
    """A connection to Postgres could not be opened; carries a human message."""


def connect(conn):
    """Open the autocommit connection every command uses, with a friendly failure.

    A mistyped host/port/user/password or an unreachable server is the most common
    first-run mistake. Raise ConnectError with a clean, one-line reason instead of
    letting psycopg's multi-line OperationalError traceback reach the user. The
    target is shown sanitized (host/db only -- never the password).
    """
    try:
        return psycopg.connect(conn, autocommit=True)
    except psycopg.OperationalError as e:
        target = conn.rsplit("@", 1)[-1] if "@" in conn else conn
        reason = " ".join(str(e).split()) or e.__class__.__name__
        if len(reason) > 300:
            reason = reason[:297] + "..."
        raise ConnectError(
            f"Could not connect to Postgres at {target}.\n"
            f"  {reason}\n"
            "Check the host, port, user, password and database in your connection "
            "string, and that the server is running and reachable."
        ) from e


def _role_flags(cur, user):
    """Whether `user` is a superuser and/or the role falsefleur itself connects as.

    Keeps the response coach from blandly recommending 'ALTER ROLE ... NOLOGIN' for
    a role that, disabled, would lock the operator out of the database or blind the
    monitor. Best-effort: on any lookup failure (or unknown role), both default to
    False, which yields the ordinary advice.
    """
    flags = {"db_user_is_superuser": False, "db_user_is_self": False}
    if not user:
        return flags
    try:
        row = cur.execute(
            "SELECT rolsuper, rolname = current_user FROM pg_roles WHERE rolname = %s",
            (user,)).fetchone()
        if row:
            flags["db_user_is_superuser"] = bool(row[0])
            flags["db_user_is_self"] = bool(row[1])
    except Exception:  # noqa: BLE001 - advisory enrichment must never break detection
        pass
    return flags


def _report_decoy_reads(cur, schema):
    """Surface per-event decoy reads logged by the decoy's logging function.

    Reads are grouped by who made them (session user, effective role, client
    address, application name), so a flood of reads from one source is one
    alert with a count rather than a flood of alerts.
    Returns (alerts emitted, read events covered).
    """
    groups = {}
    claimed = monitor.claim_decoy_reads(cur, schema)
    for e in claimed:
        groups.setdefault((e["detail"], e["source"]), []).append(e)
    for (detail, source), events in groups.items():
        first, last = events[0]["fired_at"].isoformat(), events[-1]["fired_at"].isoformat()
        when = f"at {first}" if len(events) == 1 else f"{len(events)} times, first {first}, last {last}"
        alert(
            "DECOY_READ",
            f"{detail} {when}",
            source=source or "",
            extra={
                "read_at": first,
                "last_read_at": last,
                "count": len(events),
                "db_user": events[0]["db_user"],
                "db_role": events[0]["db_role"],
                "client_addr": events[0]["client_addr"],
                "app_name": events[0]["app_name"],
                "alert_ids": [e["id"] for e in events],
                # so the remediation plan won't blindly tell you to disable a
                # superuser or the monitor's own role (see response._decoy_read)
                **_role_flags(cur, events[0]["db_user"]),
            },
        )
    return len(groups), len(claimed)


def cmd_init(conn, sensitivity="normal"):
    state = {"created_at": now(), "conn_sanitized": conn.split("@")[-1]}
    with connect(conn) as c:
        cur = c.cursor()
        # One random, non-product schema name per install, reused on re-init and
        # kept in state; nothing on disk identifies the tool by name.
        schema = monitor.resolve_schema(cur, load_state().get("schema"))
        state["schema"] = schema
        monitor.ensure_install(cur, schema)
        # A re-init rebuilds the decoy; don't lose reads logged against the old one.
        _report_decoy_reads(cur, schema)

        # 1. self-configure: find the most valuable-looking table
        scored = score_tables(cur)
        if not scored:
            print("No user tables found; nothing to protect.")
            return
        print("Schema sensitivity ranking (auto-detected):")
        for sc, tbl, cols in scored:
            print(f"   score {sc:>3}  {tbl:<20} ({', '.join(cols)})")
        top_score, top_tbl, _ = scored[0]
        state["protected_table"] = top_tbl
        print(f"\n-> Most valuable-looking table: '{top_tbl}' (score {top_score}). Mimicking it as a decoy.")

        # 2. build a decoy that mimics it (never reads the decoy -- see decoy.py)
        drop_decoys(cur, schema)
        decoy = create_decoy(cur, schema, top_tbl, column_types(cur, top_tbl))
        state["decoy_table"] = decoy["lure"]
        state["decoy_data_table"] = decoy["data"]
        state["decoy_fn"] = decoy["fn"]
        state["decoy_keys"] = decoy["keys"]
        state["alerted_keys"] = []
        print(f"-> Created decoy '{decoy['lure']}' with {decoy['rows']} rows mimicking '{top_tbl}'.")
        print("   Every read of it is logged with user, client address and timestamp.")
        if decoy["keys"]:
            print(f"-> Planted {len(decoy['keys'])} decoy credential(s) inside it.")

        # 3. baselines: the decoy's fingerprint (tamper detection) and the scan
        #    counter on its data table (mechanism E), which backs the logging view.
        state["decoy_fingerprint"] = monitor.integrity(cur, schema, decoy["lure"], decoy["data"], decoy["fn"])[3]
        state["decoy_read_baseline"] = monitor.read_counter(cur, decoy["data"], schema)
        state["decoy_reads_pending"] = 0
        state["tamper_reported"] = []
        monitor.record(cur, schema, "INIT", f"initialized; decoy '{decoy['lure']}' mimics '{top_tbl}'")
        state["alerts_count"], state["alerts_max_id"] = monitor.alert_stats(cur, schema)

        # 4. baseline: query shapes (layer-2 monitor), if pg_stat_statements present.
        #    Must come last: every statement 'check' sends has now run once, so
        #    the monitor's own queries are part of the baseline.
        state["pgss"] = monitor.pgss_available(cur)
        if state["pgss"]:
            state["learned_shapes"] = monitor.calibrate_shapes(cur, exclude=(schema, state["decoy_table"]))
            state["alerted_shapes"] = []
            state["shape_scheme"] = monitor.SHAPE_SCHEME
            print(f"-> Learned {len(state['learned_shapes'])} existing query shapes as the baseline.")
            print("   (IN-list length and ORDER BY column are normalized away, so the baseline")
            print("    stays tight; run your app's normal traffic, then 'init' again for a fuller one.)")
        else:
            print("-> pg_stat_statements not available; query-shape monitor disabled (decoys still active).")

        # 5. baseline: the database's rollback/error rate (pg_stat_database), an
        #    early-warning signal for probing. Coarse and unattributed by design,
        #    and works on managed Postgres with no extension or log access.
        snap = monitor.database_error_stats(cur)
        state["error_snapshot"] = snap
        state["error_baseline"] = monitor.seed_error_baseline(snap)
        state["error_scheme"] = monitor.ERROR_SCHEME
        state["error_alerting"] = False
        state["error_sensitivity"] = sensitivity
        print(f"-> Baselined the database error rate (~{round(state['error_baseline'] * 100, 2)}% of "
              f"transactions roll back); a sustained spike flags probing [{sensitivity} sensitivity].")

    save_state(state)
    print(f"\nState written to {state_mod.STATE_FILE}. Deception is live. "
          "Run 'ff watch' to monitor continuously, 'ff demo' to see it fire.")


def cmd_check(conn, quiet=False):
    state = load_state()
    if not state:
        print("Not initialized. Run: ff init <conn>")
        return 0
    if "decoy_fn" not in state or "schema" not in state:
        print("State was written by an older falsefleur. Re-run: ff init <conn>")
        return 0
    fired = 0
    schema = state["schema"]
    with connect(conn) as c:
        cur = c.cursor()

        # tampering: decoy objects or alert rows removed/altered since the last check.
        # Reported when the set of problems changes, so a standing problem alerts once.
        problems, alerts_ok = monitor.integrity_problems(cur, state)
        if problems != state.get("tamper_reported", []):
            if problems:
                detail = "; ".join(problems)
                alert("DECOY_TAMPERED", detail + ". Re-run 'ff init' after investigating.")
                if alerts_ok:
                    monitor.record(cur, schema, "DECOY_TAMPERED", detail)
                fired += 1
            state["tamper_reported"] = problems
        if not alerts_ok:  # nothing below can run without the alert log
            save_state(state)
            return fired

        # per-event capture: reads through the lure, with attribution
        n_alerts, n_events = _report_decoy_reads(cur, schema)
        fired += n_alerts

        # mechanism E backstop: counter movement with no logged event.
        cur_reads = monitor.read_counter(cur, state["decoy_data_table"], schema)
        if cur_reads < state["decoy_read_baseline"]:
            # Someone who can reset statistics can erase the backstop's evidence.
            detail = ("the decoy's read counter went backwards (statistics were reset, or the "
                      "server crash-recovered); unlogged reads before that cannot be ruled out")
            alert("DECOY_TAMPERED", detail)
            monitor.record(cur, schema, "DECOY_TAMPERED", detail)
            fired += 1
        pending, unattributed = monitor.reconcile_counter(
            state["decoy_read_baseline"], cur_reads, state.get("decoy_reads_pending", 0), n_events
        )
        if unattributed > 0:
            detail = (f"decoy '{state['decoy_table']}' was read {unattributed} more time(s) with no "
                      "logged attribution (rolled-back or read-only transaction, direct read of "
                      "its data table, or the per-check log cap was reached)")
            alert("DECOY_READ", detail, source=f"scan-counter; the server log may hold '{schema} :' lines")
            monitor.record(cur, schema, "DECOY_READ", detail, "scan-counter")
            fired += 1
        state["decoy_read_baseline"] = cur_reads  # re-baseline so we don't repeat-fire
        state["decoy_reads_pending"] = pending

        # mechanism C: a decoy credential surfacing in a query (best-effort).
        # The pg_stat_statements row outlives the query, so alert once per key while
        # its row persists; once the row is gone (stats reset or eviction), re-arm so
        # a later use fires again. State written before this field starts empty.
        if state.get("pgss") and state.get("decoy_keys"):
            alerted = set(state.get("alerted_keys", []))
            seen = set()
            for k in state["decoy_keys"]:
                prefix = k[:16]
                if not monitor.credential_seen(cur, prefix):
                    continue
                seen.add(prefix)
                if prefix not in alerted:
                    alert("DECOY_CREDENTIAL_USE", f"decoy credential {prefix}... appeared in a query")
                    monitor.record(cur, schema, "DECOY_CREDENTIAL_USE", prefix)
                    fired += 1
            state["alerted_keys"] = sorted(seen)

        # layer-2: new normalized query shapes vs learned baseline (alert once each)
        if state.get("pgss"):
            current = monitor.current_shapes(  # {fingerprint: readable text}
                cur, exclude=(schema, state.get("decoy_table") or ""))
            if state.get("shape_scheme") != monitor.SHAPE_SCHEME:
                # State predates this normalization scheme (or a schema bump): the old
                # fingerprints are not comparable, so re-baseline silently rather than
                # alert on every shape under the new scheme.
                state["learned_shapes"] = list(current)
                state["alerted_shapes"] = []
                state["shape_scheme"] = monitor.SHAPE_SCHEME
            else:
                learned = set(state.get("learned_shapes", []))
                alerted = set(state.get("alerted_shapes", []))
                new = set(current) - learned - alerted
                for fp in new:
                    alert("NEW_QUERY_SHAPE", f"unseen query shape: {current[fp].strip()}")
                    monitor.record(cur, schema, "NEW_QUERY_SHAPE", current[fp].strip())
                    fired += 1
                if new:
                    state["alerted_shapes"] = list(alerted | new)

        # error-rate signal: a spike in rolled-back transactions (pg_stat_database),
        # the early warning for probing. Alerts once, then stays quiet until the rate
        # returns to normal. State written before this feature is seeded silently.
        if state.get("error_scheme") == monitor.ERROR_SCHEME and "error_snapshot" in state:
            cur_stats = monitor.database_error_stats(cur)
            res = monitor.assess_error_rate(
                state["error_snapshot"], cur_stats, state["error_baseline"],
                state.get("error_sensitivity", "normal"))
            if res["spike"] and not state.get("error_alerting"):
                alert("ERROR_SPIKE", res["detail"])
                monitor.record(cur, schema, "ERROR_SPIKE", res["detail"])
                fired += 1
                state["error_alerting"] = True
            elif res["enough"] and not res["spike"]:
                state["error_alerting"] = False  # rate back to normal; re-arm
            state["error_baseline"] = res["new_baseline"]
            state["error_snapshot"] = cur_stats
        else:
            state["error_snapshot"] = monitor.database_error_stats(cur)
            state["error_baseline"] = monitor.seed_error_baseline(state["error_snapshot"])
            state["error_scheme"] = monitor.ERROR_SCHEME
            state.setdefault("error_alerting", False)
            state.setdefault("error_sensitivity", "normal")

        state["alerts_count"], state["alerts_max_id"] = monitor.alert_stats(cur, schema)

    save_state(state)
    if fired == 0 and not quiet:
        print(f"[ok] {now()}  no intrusion signals. Decoys quiet, query shapes match baseline.")
    return fired


def cmd_watch(conn, interval=15.0):
    """Run `check` on a loop until stopped -- this is how the tool runs in production.

    A single `check` is a point-in-time scan; nobody runs it by hand every few
    seconds, so on its own the tool detects nothing between invocations. This loop
    is the detector. Decoy reads are logged the instant they happen (by the decoy's
    own function); `watch` is what surfaces them -- and the counter, credential, and
    query-shape signals -- to your console and webhook with low latency.

    Resilient by design: each tick opens a fresh connection, and a transient error
    (database restart, network blip) is logged and retried rather than fatal, so
    monitoring survives a bounce of the database. Stops cleanly on Ctrl-C or SIGTERM
    (so `systemctl stop` / `docker stop` shut it down without a traceback).
    """
    state = load_state()
    if not state or "schema" not in state:
        print("Not initialized. Run: ff init <conn>")
        return
    interval = max(1.0, float(interval))

    # A daemon's output usually goes to a logfile or pipe, where stdout is
    # block-buffered -- alerts would sit unseen in the buffer. Flush per line so
    # they reach the log (and the operator) the moment they're printed.
    try:
        sys.stdout.reconfigure(line_buffering=True)
    except (AttributeError, ValueError):
        pass

    stopping = {"flag": False}
    def _stop(_signum, _frame):
        stopping["flag"] = True
    try:  # SIGTERM only exists / is settable on the main thread of some platforms
        signal.signal(signal.SIGTERM, _stop)
    except (ValueError, AttributeError, OSError):
        pass

    print(f"[watch] {now()}  monitoring '{state.get('decoy_table','?')}' every "
          f"{interval:g}s. Ctrl-C to stop.")
    checks = total_alerts = 0
    last_beat = time.monotonic()
    HEARTBEAT = 300.0  # seconds of quiet before a "still alive" line
    try:
        while not stopping["flag"]:
            start = time.monotonic()
            try:
                fired = cmd_check(conn, quiet=True)
                checks += 1
                total_alerts += fired
                if fired:
                    last_beat = time.monotonic()  # real events are their own heartbeat
                elif time.monotonic() - last_beat >= HEARTBEAT:
                    print(f"[watch] {now()}  alive; {checks} checks, {total_alerts} alert(s) so far.")
                    last_beat = time.monotonic()
            except KeyboardInterrupt:
                raise
            except Exception as e:  # noqa: BLE001 - monitoring must outlive a transient error
                print(f"[watch] {now()}  check failed ({type(e).__name__}: {e}); retrying in {interval:g}s")
            # sleep the rest of the interval, waking promptly if asked to stop
            remaining = max(0.0, interval - (time.monotonic() - start))
            while remaining > 0 and not stopping["flag"]:
                step = min(0.5, remaining)
                time.sleep(step)
                remaining -= step
    except KeyboardInterrupt:
        pass
    print(f"\n[watch] {now()}  stopped after {checks} checks, {total_alerts} alert(s).")


def cmd_demo(conn):
    state = load_state()
    if not state:
        print("Not initialized. Run: ff init <conn>")
        return
    decoy = state["decoy_table"]
    print("Simulating an attacker who found the database and is looking around...\n")
    with connect(conn) as c:
        cur = c.cursor()
        print(f'  attacker> SELECT * FROM "{decoy}";   -- browsing what looks like the crown jewels')
        cur.execute(sql.SQL("SELECT * FROM {}").format(sql.Identifier("public", decoy)))
        cur.fetchall()
        print("  attacker> SELECT * FROM information_schema.tables;   -- enumerating the schema")
        cur.execute("SELECT table_name FROM information_schema.tables")
        cur.fetchall()
        print("  attacker> probing for secret tables and trying a little injection...")
        probes = [f"SELECT * FROM {t}" for t in (
            "users", "admins", "accounts", "secrets", "api_keys", "tokens",
            "customers", "payments", "cards", "passwords", "credentials", "sessions",
        )] + [
            "SELECT * FROM users WHERE id = 1 OR 1=1 --",
            "SELECT * FROM users UNION SELECT NULL --",
            "SELECT pg_sleep(0) FROM nonexistent_t; DROP TABLE x --",
        ]
        failed = 0
        for _ in range(4):  # a burst, so it clears the error-spike threshold on a quiet db
            for q in probes:
                try:
                    cur.execute(q)
                    cur.fetchall()
                except Exception:  # noqa: BLE001 -- a failing probe is the whole point
                    failed += 1
        print(f"  attacker> ...{failed} of those failed (nonexistent tables / bad SQL).")
    print("\nNow running the monitor:\n")
    n = cmd_check(conn)
    print(f"\n=> {n} alert(s) fired from one bit of snooping -- a decoy read, a new query shape, and "
          "an error spike. In production these would hit your phone.")


def cmd_status(conn):
    state = load_state()
    if not state:
        print("Not initialized.")
        return
    shown = {k: (v if k != "learned_shapes" else f"<{len(v)} shapes>") for k, v in state.items()}
    print(json.dumps(shown, indent=2))
    if "schema" not in state:
        return
    with connect(conn) as c:
        cur = c.cursor()
        print(f"\nalerts recorded so far: {monitor.alert_stats(cur, state['schema'])[0]}")


def cmd_respond(conn, limit=20):
    """Turn recent alerts into a prioritized 'what do I do now' briefing.

    Read-only: it reads the alert log and prints a plan per alert, most urgent
    first. This is the response coach a non-expert opens when their phone buzzes.
    """
    state = load_state()
    if not state or "schema" not in state:
        print("Not initialized. Run: ff init <conn>")
        return
    with connect(conn) as c:
        cur = c.cursor()
        rows = monitor.recent_alerts(cur, state["schema"], limit)
        # Enrich decoy-read rows with live role facts so the plan is accurate even
        # when replayed from the log (the flags are not stored as alert columns).
        for r in rows:
            if r["kind"] == "DECOY_READ":
                r.update(_role_flags(cur, r.get("db_user")))
    if not rows:
        print("No alerts recorded. Nothing to respond to -- the deception is quiet.")
        return
    rows.sort(key=lambda r: (response.SEVERITY_ORDER.get(response.advice(r["kind"], r)["severity"], 9),
                             -r["id"]))
    print(f"falsefleur response briefing -- {len(rows)} recent alert(s), most urgent first:\n")
    for r in rows:
        plan = response.advice(r["kind"], r)
        who = r.get("db_user") or "?"
        frm = r.get("client_addr") or "?"
        print(f"[{plan['severity'].upper()}] {r['kind']}  "
              f"({r['fired_at']:%Y-%m-%d %H:%M:%SZ})  user={who} from={frm}")
        print(response.format_plan(plan, indent="   "))
        print()


def cmd_test_alert():
    """Send one synthetic alert through FALSEFLEUR_WEBHOOK to confirm it is wired.

    No database involved -- this is the onboarding check: paste your Slack/Discord
    (or custom) webhook URL into FALSEFLEUR_WEBHOOK and run this to see an alert
    actually arrive, before trusting it to carry a real one.
    """
    hook = os.environ.get("FALSEFLEUR_WEBHOOK")
    if not hook:
        print("No webhook configured. Set FALSEFLEUR_WEBHOOK to your Slack, Discord, or "
              "custom webhook URL, then re-run 'ff test-alert'.")
        print("  Slack:   https://api.slack.com/messaging/webhooks")
        print("  Discord: Server Settings -> Integrations -> Webhooks -> New Webhook")
        return 1
    print(f"Sending a test alert to the configured webhook (detected: {webhook_kind(hook)})...")
    alert("TEST", "falsefleur test alert -- if you can see this, your notifications are wired "
                  "correctly. A real alert looks like this, with attribution and a response plan.",
          source="ff test-alert")
    return 0


def main(argv=None):
    # Never let a console's encoding crash the monitor: an alert can carry an
    # attacker-controlled role name or query fragment with characters a legacy
    # code page (e.g. Windows cp1252) cannot encode. Replace those rather than
    # raise UnicodeEncodeError mid-check.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    parser = argparse.ArgumentParser(prog="ff", description="falsefleur -- self-configuring deception for Postgres")
    parser.add_argument("--version", action="version", version=f"falsefleur {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("check", "demo", "status"):
        p = sub.add_parser(name, help=f"{name} the deception")
        p.add_argument("conn", help="Postgres URL, e.g. postgresql://user:pass@host:5432/db")
    pi = sub.add_parser("init", help="init the deception")
    pi.add_argument("conn", help="Postgres URL, e.g. postgresql://user:pass@host:5432/db")
    pi.add_argument("--sensitivity", choices=("low", "normal", "high"), default="normal",
                    help="error-spike sensitivity: low=fewest alerts, high=most (default normal)")
    pw = sub.add_parser("watch", help="run check continuously (production mode)")
    pw.add_argument("conn", help="Postgres URL, e.g. postgresql://user:pass@host:5432/db")
    pw.add_argument("--interval", type=float, default=15.0,
                    help="seconds between checks (default 15; minimum 1)")
    pr = sub.add_parser("respond", help="remediation briefing for recent alerts")
    pr.add_argument("conn", help="Postgres URL, e.g. postgresql://user:pass@host:5432/db")
    pr.add_argument("--limit", type=int, default=20, help="how many recent alerts to brief (default 20)")
    sub.add_parser("test-alert", help="send a test alert to FALSEFLEUR_WEBHOOK (no database)")
    args = parser.parse_args(argv)
    if args.command == "test-alert":
        return cmd_test_alert()
    try:
        if args.command == "watch":
            cmd_watch(args.conn, args.interval)
        elif args.command == "respond":
            cmd_respond(args.conn, args.limit)
        elif args.command == "init":
            cmd_init(args.conn, sensitivity=args.sensitivity)
        else:
            {"check": cmd_check, "demo": cmd_demo, "status": cmd_status}[args.command](args.conn)
    except ConnectError as e:
        print(str(e), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
