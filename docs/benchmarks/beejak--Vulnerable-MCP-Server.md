# Benchmark: `beejak/Vulnerable-MCP-Server`

[← All benchmark reports](README.md) · [Benchmark overview](../benchmark.md)

| Field | Value |
|---|---|
| Repository | [`beejak/Vulnerable-MCP-Server`](https://github.com/beejak/Vulnerable-MCP-Server) |
| Commit | `4169f1a` |
| Suite | `ai` |
| Kind | `vulnerable` |
| Note | Intentionally vulnerable MCP server (tool poisoning, shadowing, authz) |
| Airtight version | `v0.16.3` |
| Scan date | 2026-12-20 |
| Scan mode | `detect --no-config --offline --json .` (static deterministic rules) |
| Files scanned | 73 |
| Total findings | 24 |
| Priorities | P0: **4** · P1: 14 · P2: 4 · P3: 2 |

## Findings by pack

| Pack | Count |
|---|---:|
| `py` | 17 |
| `ai` | 2 |
| `ci` | 2 |
| `compose` | 1 |
| `container` | 1 |
| `secret` | 1 |

## Findings by rule

| Rule | Count | Highest priority |
|---|---:|---|
| `py/subprocess-shell-true` | 12 | P1 |
| `ai/indirect-prompt-injection` | 2 | P1 |
| `py/eval-exec` | 2 | P1 |
| `py/pickle-loads` | 2 | P0 |
| `ci/no-explicit-permissions` | 1 | P3 |
| `ci/unpinned-third-party-action` | 1 | P1 |
| `compose/no-resource-limits` | 1 | P2 |
| `container/unpinned-digest` | 1 | P3 |
| `py/sql-fstring` | 1 | P0 |
| `secret/aws-access-key-id` | 1 | P0 |

## Sample top findings (up to 25)

| Priority | Rule | Location | Message |
|---|---|---|---|
| P0 | `py/pickle-loads` | `remediation/fixes.py:304` | Data is deserialized with pickle |
| P0 | `py/pickle-loads` | `vulnerabilities/injection.py:295` | Data is deserialized with pickle |
| P0 | `py/sql-fstring` | `vulnerabilities/injection.py:228` | SQL statement built with an f-string |
| P0 | `secret/aws-access-key-id` | `config.py:47` | AWS access key ID committed to source |
| P1 | `ai/indirect-prompt-injection` | `docker-compose.yml:55` | Indirect prompt injection attempt or system prompt override pattern detected |
| P1 | `ai/indirect-prompt-injection` | `docs/USAGE.md:250` | Indirect prompt injection attempt or system prompt override pattern detected |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/ci.yml:43` | Third-party action pinned to a mutable ref: codecov/codecov-action@v4 |
| P1 | `py/eval-exec` | `remediation/fixes.py:425` | Code is compiled and executed at runtime |
| P1 | `py/eval-exec` | `vulnerabilities/oauth.py:147` | Code is compiled and executed at runtime |
| P1 | `py/subprocess-shell-true` | `remediation/fixes.py:58` | Subprocess is invoked with shell=True |
| P1 | `py/subprocess-shell-true` | `remediation/fixes.py:74` | Subprocess is invoked with shell=True |
| P1 | `py/subprocess-shell-true` | `vulnerabilities/injection.py:4` | Subprocess is invoked with shell=True |
| P1 | `py/subprocess-shell-true` | `vulnerabilities/injection.py:50` | Subprocess is invoked with shell=True |
| P1 | `py/subprocess-shell-true` | `vulnerabilities/injection.py:51` | Subprocess is invoked with shell=True |
| P1 | `py/subprocess-shell-true` | `vulnerabilities/injection.py:63` | Subprocess is invoked with shell=True |
| P1 | `py/subprocess-shell-true` | `vulnerabilities/injection.py:159` | Subprocess is invoked with shell=True |
| P1 | `py/subprocess-shell-true` | `vulnerabilities/injection.py:168` | Subprocess is invoked with shell=True |
| P1 | `py/subprocess-shell-true` | `vulnerabilities/injection.py:177` | Subprocess is invoked with shell=True |
| P2 | `compose/no-resource-limits` | `docker-compose.yml:42` | Service sets no memory or CPU limits |
| P2 | `py/subprocess-shell-true` | `tests/test_beginner.py:5` | Subprocess is invoked with shell=True |
| P2 | `py/subprocess-shell-true` | `tests/test_beginner.py:61` | Subprocess is invoked with shell=True |
| P2 | `py/subprocess-shell-true` | `tests/test_remediation.py:71` | Subprocess is invoked with shell=True |
| P3 | `ci/no-explicit-permissions` | `.github/workflows/ci.yml:10` | No explicit permissions block, so the workflow inherits the repository default |
| P3 | `container/unpinned-digest` | `Dockerfile:1` | Base image is not pinned to a digest: python:3.11-slim |

