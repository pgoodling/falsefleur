"""falseflure command-line interface:  ff <command> <conn>

Commands:
  init   <conn>   Read schema, auto-place a decoy table + decoy credential,
                  capture the decoy-read baseline and the query-shape baseline.
  check  <conn>   Detect decoy reads, decoy-credential use, and new query shapes.
  demo   <conn>   Simulate an attacker touching the decoy, then run check.
  status <conn>   Show what is installed.

<conn> is a Postgres URL, e.g. postgresql://user:pass@host:5432/dbname
"""
import argparse
import json

import psycopg

from . import __version__, monitor
from .alerts import alert, now
from .decoy import create_decoy
from .schema import column_types, score_tables
from .state import STATE_FILE, load_state, save_state


def cmd_init(conn):
    state = {"created_at": now(), "conn_sanitized": conn.split("@")[-1]}
    with psycopg.connect(conn, autocommit=True) as c:
        cur = c.cursor()
        cur.execute(
            """CREATE TABLE IF NOT EXISTS falseflure_alerts(
                   id serial PRIMARY KEY, fired_at timestamptz DEFAULT clock_timestamp(),
                   kind text, detail text, source text)"""
        )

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

        # 2. build a decoy table that mimics it (never reads the decoy -- see decoy.py)
        coltypes = column_types(cur, top_tbl)
        decoy, decoy_keys = create_decoy(cur, top_tbl, coltypes)
        state["decoy_table"] = decoy
        state["decoy_keys"] = decoy_keys
        print(f"-> Created decoy table '{decoy}' with 3 rows mimicking '{top_tbl}'.")
        if decoy_keys:
            print(f"-> Planted {len(decoy_keys)} decoy credential(s) inside it.")

        # 3. baseline: decoy-read counter (mechanism E)
        state["decoy_read_baseline"] = monitor.read_counter(cur, decoy)

        # 4. baseline: query shapes (layer-2 monitor), if pg_stat_statements present
        state["pgss"] = monitor.pgss_available(cur)
        if state["pgss"]:
            state["learned_shapes"] = monitor.learn_shapes(cur)
            state["alerted_shapes"] = []
            print(f"-> Learned {len(state['learned_shapes'])} existing query shapes as the baseline.")
            print("   (run your app's normal traffic, then 'init' again to capture a fuller baseline.)")
        else:
            print("-> pg_stat_statements not available; query-shape monitor disabled (decoys still active).")

    save_state(state)
    print(f"\nState written to {STATE_FILE}. Deception is live. Run 'ff check' to detect, 'ff demo' to see it fire.")


def cmd_check(conn, quiet=False):
    state = load_state()
    if not state:
        print("Not initialized. Run: ff init <conn>")
        return 0
    fired = 0
    with psycopg.connect(conn, autocommit=True) as c:
        cur = c.cursor()
        decoy = state["decoy_table"]

        # mechanism E: decoy table read since baseline?
        cur_reads = monitor.read_counter(cur, decoy)
        if cur_reads > state["decoy_read_baseline"]:
            n = cur_reads - state["decoy_read_baseline"]
            alert("DECOY_READ", f"decoy table '{decoy}' was read {n} time(s) since baseline")
            cur.execute("INSERT INTO falseflure_alerts(kind,detail) VALUES(%s,%s)",
                        ("DECOY_READ", f"{decoy} read {n}x"))
            state["decoy_read_baseline"] = cur_reads  # re-baseline so we don't repeat-fire
            fired += 1

        # mechanism C: a decoy credential surfacing in a query (best-effort)
        if state.get("pgss") and state.get("decoy_keys"):
            for k in state["decoy_keys"]:
                cur.execute("SELECT query FROM pg_stat_statements WHERE query LIKE %s LIMIT 1", (f"%{k[:16]}%",))
                if cur.fetchone():
                    alert("DECOY_CREDENTIAL_USE", f"decoy credential {k[:16]}... appeared in a query")
                    cur.execute("INSERT INTO falseflure_alerts(kind,detail) VALUES(%s,%s)",
                                ("DECOY_CREDENTIAL_USE", k[:16]))
                    fired += 1

        # layer-2: new query shapes vs learned baseline (alert once each)
        if state.get("pgss"):
            learned = set(state.get("learned_shapes", []))
            alerted = set(state.get("alerted_shapes", []))
            current = set(monitor.learn_shapes(cur))
            new = current - learned - alerted
            if new:
                for _qid, qtext in monitor.shape_texts(cur, new):
                    alert("NEW_QUERY_SHAPE", f"unseen query shape: {qtext.strip()}")
                    cur.execute("INSERT INTO falseflure_alerts(kind,detail) VALUES(%s,%s)",
                                ("NEW_QUERY_SHAPE", qtext.strip()))
                    fired += 1
                state["alerted_shapes"] = list(alerted | {int(q) for q in new})

    save_state(state)
    if fired == 0 and not quiet:
        print(f"[ok] {now()}  no intrusion signals. Decoys quiet, query shapes match baseline.")
    return fired


def cmd_demo(conn):
    state = load_state()
    if not state:
        print("Not initialized. Run: ff init <conn>")
        return
    decoy = state["decoy_table"]
    print("Simulating an attacker who found the database and is looking around...\n")
    with psycopg.connect(conn, autocommit=True) as c:
        cur = c.cursor()
        print(f'  attacker> SELECT * FROM "{decoy}";   -- browsing what looks like the crown jewels')
        cur.execute(f'SELECT * FROM "{decoy}"')
        cur.fetchall()
        print("  attacker> SELECT * FROM information_schema.tables;   -- enumerating the schema")
        cur.execute("SELECT table_name FROM information_schema.tables")
        cur.fetchall()
    print("\nNow running the monitor:\n")
    n = cmd_check(conn)
    print(f"\n=> {n} alert(s) fired from one bit of snooping. In production these would hit your phone.")


def cmd_status(conn):
    state = load_state()
    if not state:
        print("Not initialized.")
        return
    shown = {k: (v if k != "learned_shapes" else f"<{len(v)} shapes>") for k, v in state.items()}
    print(json.dumps(shown, indent=2))
    with psycopg.connect(conn, autocommit=True) as c:
        cur = c.cursor()
        cur.execute("SELECT count(*) FROM falseflure_alerts")
        print(f"\nalerts recorded so far: {cur.fetchone()[0]}")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="ff", description="falseflure -- self-configuring deception for Postgres")
    parser.add_argument("--version", action="version", version=f"falseflure {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("init", "check", "demo", "status"):
        p = sub.add_parser(name, help=f"{name} the deception")
        p.add_argument("conn", help="Postgres URL, e.g. postgresql://user:pass@host:5432/db")
    args = parser.parse_args(argv)
    {"init": cmd_init, "check": cmd_check, "demo": cmd_demo, "status": cmd_status}[args.command](args.conn)


if __name__ == "__main__":
    main()
