"""Persistent state: a human-readable JSON file so nothing the tool does is hidden."""
import json
import os

STATE_FILE = os.environ.get("FALSEFLURE_STATE", ".falseflure_state.json")


def load_state():
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE) as f:
            return json.load(f)
    return {}


def save_state(state):
    with open(STATE_FILE, "w") as f:
        json.dump(state, f, indent=2)
