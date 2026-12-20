# Benchmark: `pallets/flask`

[← All benchmark reports](README.md) · [Benchmark overview](../benchmark.md)

| Field | Value |
|---|---|
| Repository | [`pallets/flask`](https://github.com/pallets/flask) |
| Commit | `49943b5` |
| Suite | `app` |
| Kind | `clean` |
| Note | actively maintained Python web framework |
| Airtight version | `v0.16.3` |
| Scan date | 2026-12-20 |
| Scan mode | `detect --no-config --offline --json .` (static deterministic rules) |
| Files scanned | 231 |
| Total findings | 7 |
| Priorities | P0: **1** · P1: 6 · P2: 0 · P3: 0 |

## Findings by pack

| Pack | Count |
|---|---:|
| `secret` | 4 |
| `py` | 3 |

## Findings by rule

| Rule | Count | Highest priority |
|---|---:|---|
| `secret/env-file-tracked` | 4 | P1 |
| `py/eval-exec` | 2 | P1 |
| `py/flask-debug-enabled` | 1 | P0 |

## Sample top findings (up to 25)

| Priority | Rule | Location | Message |
|---|---|---|---|
| P0 | `py/flask-debug-enabled` | `src/flask/config.py:65` | Debug mode is enabled |
| P1 | `py/eval-exec` | `src/flask/cli.py:1022` | Code is compiled and executed at runtime |
| P1 | `py/eval-exec` | `src/flask/config.py:209` | Code is compiled and executed at runtime |
| P1 | `secret/env-file-tracked` | `tests/test_apps/.env:1` | Environment file with assignments is present in the working tree |
| P1 | `secret/env-file-tracked` | `tests/test_apps/.env:2` | Environment file with assignments is present in the working tree |
| P1 | `secret/env-file-tracked` | `tests/test_apps/.env:3` | Environment file with assignments is present in the working tree |
| P1 | `secret/env-file-tracked` | `tests/test_apps/.env:4` | Environment file with assignments is present in the working tree |

