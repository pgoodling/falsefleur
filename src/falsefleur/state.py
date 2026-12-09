"""Persistent state: a human-readable JSON file so nothing the tool does is hidden."""
import json
import os

def _default_state_file():
    """The state file this install uses.

    Honors FALSEFLEUR_STATE, falling back to the pre-rename FALSEFLURE_STATE.
    With neither set, defaults to .falsefleur_state.json, but adopts an existing
    .falseflure_state.json written by a pre-rename install so setups keep working.
    """
    env = os.environ.get("FALSEFLEUR_STATE") or os.environ.get("FALSEFLURE_STATE")
    if env:
        return env
    new, old = ".falsefleur_state.json", ".falseflure_state.json"
    if not os.path.exists(new) and os.path.exists(old):
        return old
    return new


STATE_FILE = _default_state_file()


def load_state():
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE) as f:
            return json.load(f)
    return {}


def save_state(state):
    with open(STATE_FILE, "w") as f:
        json.dump(state, f, indent=2)
