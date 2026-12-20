# Benchmark: `psf/requests`

[← All benchmark reports](README.md) · [Benchmark overview](../benchmark.md)

| Field | Value |
|---|---|
| Repository | [`psf/requests`](https://github.com/psf/requests) |
| Commit | `76dfda3` |
| Suite | `app` |
| Kind | `clean` |
| Note | actively maintained Python HTTP client |
| Airtight version | `v0.16.3` |
| Scan date | 2026-12-20 |
| Scan mode | `detect --no-config --offline --json .` (static deterministic rules) |
| Files scanned | 122 |
| Total findings | 9 |
| Priorities | P0: **0** · P1: 6 · P2: 3 · P3: 0 |

## Findings by pack

| Pack | Count |
|---|---:|
| `secret` | 4 |
| `dep` | 3 |
| `py` | 2 |

## Findings by rule

| Rule | Count | Highest priority |
|---|---:|---|
| `secret/private-key-pem` | 4 | P1 |
| `dep/pip-unpinned` | 3 | P2 |
| `py/cert-reqs-none` | 2 | P1 |

## Sample top findings (up to 25)

| Priority | Rule | Location | Message |
|---|---|---|---|
| P1 | `py/cert-reqs-none` | `src/requests/adapters.py:99` | TLS verification mode is set to CERT_NONE |
| P1 | `py/cert-reqs-none` | `src/requests/adapters.py:344` | TLS verification mode is set to CERT_NONE |
| P1 | `secret/private-key-pem` | `tests/certs/expired/ca/ca-private.key:1` | Private key material committed to source |
| P1 | `secret/private-key-pem` | `tests/certs/expired/server/server.key:1` | Private key material committed to source |
| P1 | `secret/private-key-pem` | `tests/certs/mtls/client/client.key:1` | Private key material committed to source |
| P1 | `secret/private-key-pem` | `tests/certs/valid/server/server.key:1` | Private key material committed to source |
| P2 | `dep/pip-unpinned` | `requirements-dev.txt:3` | Requirement has no version constraint |
| P2 | `dep/pip-unpinned` | `requirements-dev.txt:6` | Requirement has no version constraint |
| P2 | `dep/pip-unpinned` | `requirements-dev.txt:7` | Requirement has no version constraint |

