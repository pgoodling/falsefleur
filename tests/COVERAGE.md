# Test coverage map

How to run: see `CLAUDE.md` (Tests). Unit-only: `.venv\Scripts\python -m pytest`; set `FALSEFLEUR_TEST_DSN` (throwaway server only) to include the DB tests.

Status: covered = happy path and main failure paths tested; partial = some paths; gap = nothing catches a regression.

| Flow | Status | Test files |
|---|---|---|
| `ff init` | covered | test_cli_commands (sensitivity, re-init keeps schema and unreported reads), test_attribution (lure naming, fake rows, upgrade), test_scoring, conftest `env` |
| `ff check` | covered | test_attribution, test_redteam, test_error_signal, test_shape_normalization, test_cli_commands |
| `ff watch` | covered | test_watch (loop, transient error, interval clamp, heartbeat) |
| `ff respond` | covered | test_response, test_error_signal, test_credential_use, test_cli_commands |
| `ff demo` | covered | test_cli_commands (fires DECOY_READ, ERROR_SPIKE, NEW_QUERY_SHAPE) |
| `ff status` | covered | test_cli_commands |
| `ff test-alert` | covered | test_alerts_webhook, test_webhook_delivery |
| CLI errors (`main`, bad DSN) | covered | test_cli_errors |
| DECOY_READ | covered | test_attribution, test_redteam |
| DECOY_TAMPERED | covered | test_redteam (sabotage, stats reset) |
| DECOY_CREDENTIAL_USE | partial | test_credential_use (2 strict xfails, see bugs below) |
| NEW_QUERY_SHAPE | covered | test_shape_normalization, test_error_signal |
| ERROR_SPIKE | covered | test_error_signal |
| Webhook delivery | covered | test_alerts_webhook (formats, escaping), test_webhook_delivery (failure, timeout, end-to-end) |
| `ff respond` remediation advice | covered | test_response |

## Known gaps

- DECOY_CREDENTIAL_USE re-fires on every check while the pg_stat_statements row exists (xfail in test_credential_use).
- DECOY_CREDENTIAL_USE misses a stolen key used as a literal in an ordinary SELECT, because pg_stat_statements normalizes literals (xfail in test_credential_use).
- `ff init` on a database with no user tables ("nothing to protect") is untested.
- `ff init` without pg_stat_statements (shape monitor disabled) is untested end to end.
- `ff watch` SIGTERM handling is untested.
- No coverage tool is installed, so this map is from reading code and tests, not measured.
