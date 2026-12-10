"""The response coach: turn an alert into what to do about it.

"Detection without a response plan is just anxiety." A decoy read or a new query
shape tells a non-expert that something is wrong but not what to do next; this
module maps each alert kind -- plus whatever attribution we captured -- into a
short, prioritized remediation plan with ready-to-run commands.

Pure and side-effect free: it builds text, it never touches the database. The
commands it emits are *suggestions for a human to run*, so any value that an
attacker can influence (a role name, a client address) is quoted/escaped as a SQL
identifier or string literal, and free-form, attacker-controlled text (application
name, raw query) is never interpolated into a runnable command.
"""
import ipaddress


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "info": 3}


def _ident(name):
    """Quote a SQL identifier (role, table) safely."""
    return '"' + str(name).replace('"', '""') + '"'


def _lit(val):
    """Quote a SQL string literal safely."""
    return "'" + str(val).replace("'", "''") + "'"


def _is_addr(addr):
    try:
        ipaddress.ip_address(str(addr))
        return True
    except ValueError:
        return False


def _decoy_read(info):
    user = info.get("db_user")
    role = info.get("db_role") or user
    addr = info.get("client_addr")
    is_super = bool(info.get("db_user_is_superuser"))
    is_self = bool(info.get("db_user_is_self"))
    steps = []
    if user:
        where = f"usename = {_lit(user)}"
        if addr and _is_addr(addr):
            where += f" AND client_addr = {_lit(addr)}"
        steps.append({
            "do": f"See what the session(s) for '{user}' are doing right now.",
            "run": ("SELECT pid, usename, client_addr, application_name, state, query_start,\n"
                    "       left(query, 120) AS query\n"
                    f"  FROM pg_stat_activity WHERE {where} ORDER BY query_start;"),
        })
        steps.append({
            "do": "Cut those sessions off.",
            "run": ("SELECT pg_terminate_backend(pid) FROM pg_stat_activity\n"
                    f"  WHERE {where} AND pid <> pg_backend_pid();"),
        })
        if is_super or is_self:
            # Disabling this role could lock the operator out of the database or
            # blind the monitor -- or it is a legitimate admin who read the decoy
            # by accident. Warn and prefer rotation over NOLOGIN; never recommend
            # blindly cutting off a superuser or falsefleur's own role.
            what = []
            if is_super:
                what.append("a SUPERUSER")
            if is_self:
                what.append("the role falsefleur itself connects as")
            lockout = "the database" + (" and blind this monitor" if is_self else "")
            steps.append({
                "do": (f"CAUTION: '{user}' is {' and '.join(what)}. Disabling it can lock you out of "
                       f"{lockout}, and a legitimate admin may simply have read the decoy by accident. "
                       "Do NOT run NOLOGIN until you have confirmed this is not your own admin or "
                       "application identity. If it is genuinely compromised, keep a second superuser "
                       "session open, then rotate its password rather than locking the role out."),
                "run": (f"SELECT rolname, rolsuper, rolcanlogin FROM pg_roles WHERE rolname = {_lit(user)};\n"
                        "-- only if confirmed malicious, with another admin session already open:\n"
                        f"ALTER ROLE {_ident(user)} PASSWORD '<new-strong-secret>';  -- rotate, do not lock out"),
            })
        else:
            steps.append({
                "do": (f"Stop the credential being used: disable the login, then rotate the secret your "
                       f"app maps to role '{user}' -- change it HERE and in your app's secret store."),
                "run": (f"ALTER ROLE {_ident(user)} NOLOGIN;\n"
                        f"-- after rotating the secret:  ALTER ROLE {_ident(user)} LOGIN PASSWORD '<new-strong-secret>';"),
            })
        steps.append({
            "do": f"Review what '{role}' can reach, in case more than the decoy was touched.",
            "run": ("SELECT table_schema, table_name, privilege_type\n"
                    "  FROM information_schema.role_table_grants\n"
                    f"  WHERE grantee = {_lit(role)} ORDER BY 1, 2;"),
        })
    else:
        steps.append({
            "do": ("This read carried no attribution -- a rolled-back or read-only transaction, a "
                   "direct read of the decoy's data table, or the per-check log cap was hit. Look at "
                   "who is connected now, and check the server log for lines tagged with your "
                   "install's schema name."),
            "run": ("SELECT pid, usename, client_addr, application_name, state, query_start,\n"
                    "       left(query, 120) AS query\n"
                    "  FROM pg_stat_activity WHERE usename <> current_user ORDER BY query_start;"),
        })
    return {
        "severity": "high",
        "meaning": ("A decoy was read. The decoy is bait with no legitimate use, so this is almost "
                    "certainly someone browsing data they shouldn't -- usually via a stolen or "
                    "misused credential."),
        "steps": steps,
    }


def _credential_use(info):
    return {
        "severity": "high",
        "meaning": ("A planted decoy credential appeared in a query. The key is fake and unlocks "
                    "nothing, but its use proves your real secrets were copied from wherever that "
                    "decoy key sat alongside them."),
        "steps": [
            {"do": ("Rotate the REAL credentials stored in the same place as the decoy key "
                    "(secret store, .env, config) -- assume they are compromised."), "run": None},
            {"do": "Find the session that presented the key and cut it off.",
             "run": ("SELECT pid, usename, client_addr, application_name, state, query_start\n"
                     "  FROM pg_stat_activity WHERE state <> 'idle' AND pid <> pg_backend_pid()\n"
                     "  ORDER BY query_start;")},
            {"do": ("Audit how that secret store was reached -- access logs, recent deploys, a "
                    "leaked env file or backup."), "run": None},
        ],
    }


def _new_shape(info):
    shape = (info.get("detail") or "").strip()
    look = (f"Look at the shape and decide if it is yours:\n{shape[:200]}"
            if shape else "Look at the new shape in the alert detail and decide if it is yours.")
    return {
        "severity": "medium",
        "meaning": ("A query shape your application never issues. This can be SQL injection, an "
                    "insider, or a stolen key being explored -- or simply a new deploy that added "
                    "legitimate queries."),
        "steps": [
            {"do": look, "run": None},
            {"do": "If a recent deploy legitimately added it, re-learn the baseline (learning mode).",
             "run": "ff init postgresql://.../db   # re-captures the query-shape baseline"},
            {"do": ("If it is not yours, find and cut off the session issuing it, then rotate the "
                    "credential it used."),
             "run": ("SELECT pid, usename, client_addr, application_name, state, left(query, 160) AS query\n"
                     "  FROM pg_stat_activity WHERE state <> 'idle' AND pid <> pg_backend_pid();")},
        ],
    }


def _tampered(info):
    return {
        "severity": "critical",
        "meaning": ("falsefleur's own decoy, alert log, or statistics were altered. Only a schema "
                    "owner or superuser can do that, so this is a high-privilege actor trying to "
                    "blind the detector -- treat the tool's own output as suspect."),
        "steps": [
            {"do": "Find who holds superuser or owns the schema; one of them did this.",
             "run": "SELECT rolname, rolsuper, rolcreaterole FROM pg_roles WHERE rolsuper;"},
            {"do": ("Preserve evidence from outside the database (server log, cloud audit trail) -- "
                    "the in-database log may itself be compromised."), "run": None},
            {"do": "After investigating, rebuild the deception from a trusted session.",
             "run": "ff init postgresql://.../db"},
        ],
    }


def _error_spike(info):
    return {
        "severity": "medium",
        "meaning": ("The database's rate of failed/rolled-back transactions spiked. Normal apps "
                    "rarely error, so a burst usually means probing -- SQL injection attempts, schema "
                    "enumeration, or fuzzing. This signal is coarse and NOT attributed to a user, so "
                    "treat it as an early warning to investigate, not proof on its own. Note: a bad "
                    "deploy or a migration can also spike errors."),
        "steps": [
            {"do": ("See what is running now and from where; probing often shows as many short, "
                    "failing or unusual statements from one source."),
             "run": ("SELECT pid, usename, client_addr, application_name, state, query_start,\n"
                     "       left(query, 160) AS query\n"
                     "  FROM pg_stat_activity WHERE datname = current_database()\n"
                     "    AND pid <> pg_backend_pid() ORDER BY query_start;")},
            {"do": ("Correlate: run 'ff respond' and look for a DECOY_READ or NEW_QUERY_SHAPE in the "
                    "same window. Those ARE attributed and tell you who -- the error spike is the "
                    "early warning, the decoy and shape alerts are the confirmation."),
             "run": None},
            {"do": ("Check your application and any WAF/proxy logs for 500s or injection patterns "
                    "around this time; the failing queries are visible there with their source."),
             "run": None},
            {"do": ("If it was a benign cause (a deploy, a migration, a batch job), re-baseline so it "
                    "does not keep flagging."),
             "run": "ff init postgresql://.../db   # re-captures the error-rate baseline"},
        ],
    }


_ADVISORS = {
    "DECOY_READ": _decoy_read,
    "DECOY_CREDENTIAL_USE": _credential_use,
    "NEW_QUERY_SHAPE": _new_shape,
    "DECOY_TAMPERED": _tampered,
    "ERROR_SPIKE": _error_spike,
}


def advice(kind, info=None):
    """Remediation plan for an alert: {severity, meaning, steps:[{do, run}]}.

    `info` is the attribution/context dict (db_user, db_role, client_addr, detail...),
    e.g. an alert's `extra` or a row from the alert log. Unknown kinds return an
    empty 'info' plan.
    """
    fn = _ADVISORS.get(kind)
    if not fn:
        return {"severity": "info", "meaning": f"{kind}.", "steps": []}
    return fn(info or {})


def headline(plan):
    """One scannable line for the live console: severity + the first action."""
    if not plan["steps"]:
        return f"[{plan['severity']}] {plan['meaning']}"
    first = plan["steps"][0]["do"].splitlines()[0]
    if len(first) > 100:
        first = first[:97] + "..."
    return f"[{plan['severity']}] {first}  (run 'ff respond' for the full plan)"


def format_plan(plan, indent=""):
    """Full, human-readable plan as indented text (used by `ff respond`)."""
    lines = [f"{indent}what it means: {plan['meaning']}"]
    for i, step in enumerate(plan["steps"], 1):
        lines.append(f"{indent}  {i}. {step['do']}")
        if step.get("run"):
            for rl in step["run"].splitlines():
                lines.append(f"{indent}       {rl}")
    return "\n".join(lines)
