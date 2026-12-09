"""Unit tests for the schema scorer -- no database needed.

These pin the sensitivity ranking so a future refactor can't silently change
which table falseflure chooses to protect.
"""
from falseflure.schema import SENSITIVE_HINTS


def _score(columns):
    """Mirror of score_tables' per-table scoring, factored out for a DB-free test."""
    score = 0
    for col in columns:
        lc = col.lower()
        for hint, weight in SENSITIVE_HINTS.items():
            if hint in lc:
                score += weight
    return score


def test_credential_table_outranks_plain_table():
    sessions = _score(["token", "customer_id", "expires_at"])     # token = 4
    orders = _score(["id", "customer_id", "amount_cents", "status"])  # 0
    assert sessions > orders


def test_password_column_scores_high():
    assert _score(["id", "password_hash"]) >= 5


def test_api_key_detected_as_substring():
    assert _score(["stripe_api_key"]) >= 5


def test_plain_table_scores_zero():
    assert _score(["id", "quantity", "sku"]) == 0
