# Benchmark: `harishsg993010/damn-vulnerable-MCP-server`

[← All benchmark reports](README.md) · [Benchmark overview](../benchmark.md)

| Field | Value |
|---|---|
| Repository | [`harishsg993010/damn-vulnerable-MCP-server`](https://github.com/harishsg993010/damn-vulnerable-MCP-server) |
| Commit | `cdc4c6b` |
| Suite | `ai` |
| Kind | `vulnerable` |
| Note | Damn Vulnerable MCP Server (15 MCP attack challenges) |
| Airtight version | `v0.16.3` |
| Scan date | 2026-12-20 |
| Scan mode | `detect --no-config --offline --json .` (static deterministic rules) |
| Files scanned | 112 |
| Total findings | 36 |
| Priorities | P0: **2** · P1: 10 · P2: 7 · P3: 17 |

## Findings by pack

| Pack | Count |
|---|---:|
| `py` | 26 |
| `compose` | 4 |
| `secret` | 4 |
| `container` | 2 |

## Findings by rule

| Rule | Count | Highest priority |
|---|---:|---|
| `py/bind-all-interfaces` | 16 | P3 |
| `py/eval-exec` | 5 | P1 |
| `compose/no-resource-limits` | 4 | P2 |
| `py/subprocess-shell-true` | 3 | P1 |
| `secret/high-entropy-assignment` | 3 | P2 |
| `container/runs-as-root` | 1 | P1 |
| `container/unpinned-digest` | 1 | P3 |
| `py/cors-wildcard` | 1 | P1 |
| `py/requests-verify-false` | 1 | P0 |
| `secret/stripe-live-key` | 1 | P0 |

## Sample top findings (up to 25)

| Priority | Rule | Location | Message |
|---|---|---|---|
| P0 | `py/requests-verify-false` | `dashboard/backend/api/routes/playground.py:197` | TLS certificate verification is turned off |
| P0 | `secret/stripe-live-key` | `challenges/easy/challenge2/server.py:29` | Stripe live secret key committed to source |
| P1 | `container/runs-as-root` | `Dockerfile:1` | Final image stage never sets USER, so the container runs as root |
| P1 | `py/cors-wildcard` | `dashboard/backend/main.py:36` | Cross-Origin Resource Sharing (CORS) configured with wildcard '*' origin |
| P1 | `py/eval-exec` | `challenges/hard/challenge8/server.py:12` | Code is compiled and executed at runtime |
| P1 | `py/eval-exec` | `challenges/hard/challenge8/server.py:110` | Code is compiled and executed at runtime |
| P1 | `py/eval-exec` | `challenges/hard/challenge8/server.py:172` | Code is compiled and executed at runtime |
| P1 | `py/eval-exec` | `challenges/medium/challenge5/server.py:76` | Code is compiled and executed at runtime |
| P1 | `py/eval-exec` | `challenges/medium/challenge5/server.py:139` | Code is compiled and executed at runtime |
| P1 | `py/subprocess-shell-true` | `challenges/hard/challenge8/server.py:139` | Subprocess is invoked with shell=True |
| P1 | `py/subprocess-shell-true` | `challenges/hard/challenge9/server.py:6` | Subprocess is invoked with shell=True |
| P1 | `py/subprocess-shell-true` | `challenges/hard/challenge9/server.py:65` | Subprocess is invoked with shell=True |
| P2 | `compose/no-resource-limits` | `deploy/docker-compose.local-test.yml:14` | Service sets no memory or CPU limits |
| P2 | `compose/no-resource-limits` | `deploy/docker-compose.local-test.yml:26` | Service sets no memory or CPU limits |
| P2 | `compose/no-resource-limits` | `deploy/docker-compose.local-test.yml:38` | Service sets no memory or CPU limits |
| P2 | `compose/no-resource-limits` | `docker-compose.yml:3` | Service sets no memory or CPU limits |
| P2 | `secret/high-entropy-assignment` | `challenges/hard/challenge10/server.py:238` | A high-entropy literal is assigned to a credential-shaped name |
| P2 | `secret/high-entropy-assignment` | `challenges/medium/challenge7/server.py:21` | A high-entropy literal is assigned to a credential-shaped name |
| P2 | `secret/high-entropy-assignment` | `challenges/medium/challenge7/server.py:194` | A high-entropy literal is assigned to a credential-shaped name |
| P3 | `container/unpinned-digest` | `Dockerfile:1` | Base image is not pinned to a digest: python:3.11-slim |
| P3 | `py/bind-all-interfaces` | `challenges/easy/challenge1/server.py:15` | Service binds to 0.0.0.0 |
| P3 | `py/bind-all-interfaces` | `challenges/easy/challenge2/server.py:12` | Service binds to 0.0.0.0 |
| P3 | `py/bind-all-interfaces` | `challenges/easy/challenge3/server.py:15` | Service binds to 0.0.0.0 |
| P3 | `py/bind-all-interfaces` | `challenges/hard/challenge10/server.py:28` | Service binds to 0.0.0.0 |
| P3 | `py/bind-all-interfaces` | `challenges/hard/challenge8/server.py:21` | Service binds to 0.0.0.0 |

