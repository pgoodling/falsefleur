"""Persistent state: a human-readable JSON file so nothing the tool does is hidden."""
import json
import os

def _default_state_file():
    """The state file this install uses: $FALSEFLEUR_STATE, else .falsefleur_state.json."""
    return os.environ.get("FALSEFLEUR_STATE") or ".falsefleur_state.json"


STATE_FILE = _default_state_file()


def load_state():
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE) as f:
            return json.load(f)
    return {}


def save_state(state):
    with open(STATE_FILE, "w") as f:
        json.dump(state, f, indent=2)
