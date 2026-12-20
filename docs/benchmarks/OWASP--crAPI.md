# Benchmark: `OWASP/crAPI`

[← All benchmark reports](README.md) · [Benchmark overview](../benchmark.md)

| Field | Value |
|---|---|
| Repository | [`OWASP/crAPI`](https://github.com/OWASP/crAPI) |
| Commit | `4f7d4cb` |
| Suite | `app` |
| Kind | `vulnerable` |
| Note | OWASP modern microservice API security benchmark (Go/Python/Node) |
| Airtight version | `v0.16.3` |
| Scan date | 2026-12-20 |
| Scan mode | `detect --no-config --offline --json .` (static deterministic rules) |
| Files scanned | 521 |
| Total findings | 269 |
| Priorities | P0: **19** · P1: 167 · P2: 46 · P3: 37 |

## Findings by pack

| Pack | Count |
|---|---:|
| `secret` | 105 |
| `k8s` | 53 |
| `ci` | 45 |
| `container` | 26 |
| `py` | 26 |
| `dep` | 7 |
| `java` | 3 |
| `compose` | 2 |
| `go` | 2 |

## Findings by rule

| Rule | Count | Highest priority |
|---|---:|---|
| `secret/env-file-tracked` | 92 | P1 |
| `ci/unpinned-third-party-action` | 43 | P1 |
| `container/unpinned-digest` | 13 | P3 |
| `k8s/automount-service-account-token` | 10 | P3 |
| `k8s/missing-seccomp-profile` | 10 | P2 |
| `k8s/unconfined-apparmor` | 10 | P1 |
| `k8s/writable-root-filesystem` | 10 | P3 |
| `py/requests-verify-false` | 10 | P0 |
| `k8s/latest-image-tag` | 8 | P2 |
| `container/missing-healthcheck` | 7 | P2 |
| `dep/pip-unpinned` | 7 | P2 |
| `py/random-for-secret` | 7 | P1 |
| `container/runs-as-root` | 6 | P1 |
| `secret/private-key-pem` | 6 | P0 |
| `secret/jwt-with-claims` | 4 | P2 |
| `k8s/no-resource-limits` | 3 | P2 |
| `secret/high-entropy-assignment` | 3 | P2 |
| `ci/no-explicit-permissions` | 2 | P3 |
| `compose/no-resource-limits` | 2 | P2 |
| `go/tls-insecure-skip-verify` | 2 | P1 |
| `java/trust-all-certs` | 2 | P1 |
| `k8s/nodeport-service` | 2 | P2 |
| `py/bind-all-interfaces` | 2 | P3 |
| `py/cors-wildcard` | 2 | P1 |
| `py/flask-debug-enabled` | 2 | P0 |
| `java/spring-csrf-disabled` | 1 | P1 |
| `py/csrf-exempt` | 1 | P1 |
| `py/jwt-algorithm-none` | 1 | P0 |
| `py/jwt-decode-unverified` | 1 | P1 |

## Sample top findings (up to 25)

| Priority | Rule | Location | Message |
|---|---|---|---|
| P0 | `py/flask-debug-enabled` | `services/chatbot/src/chatbot/app.py:39` | Debug mode is enabled |
| P0 | `py/flask-debug-enabled` | `services/workshop/crapi_site/settings.py:62` | Debug mode is enabled |
| P0 | `py/jwt-algorithm-none` | `services/workshop/utils/jwt.py:61` | JWT verification disabled via verify=False, verify_signature=False, or none algorithm |
| P0 | `py/requests-verify-false` | `services/chatbot/src/mcpserver/auth/middleware.py:74` | TLS certificate verification is turned off |
| P0 | `py/requests-verify-false` | `services/chatbot/src/mcpserver/auth/middleware.py:107` | TLS certificate verification is turned off |
| P0 | `py/requests-verify-false` | `services/chatbot/src/mcpserver/server.py:48` | TLS certificate verification is turned off |
| P0 | `py/requests-verify-false` | `services/chatbot/src/mcpserver/server.py:91` | TLS certificate verification is turned off |
| P0 | `py/requests-verify-false` | `services/chatbot/src/mcpserver/server.py:113` | TLS certificate verification is turned off |
| P0 | `py/requests-verify-false` | `services/chatbot/src/mcpserver/server.py:153` | TLS certificate verification is turned off |
| P0 | `py/requests-verify-false` | `services/workshop/core/management/commands/seed_database.py:220` | TLS certificate verification is turned off |
| P0 | `py/requests-verify-false` | `services/workshop/crapi/merchant/views.py:91` | TLS certificate verification is turned off |
| P0 | `py/requests-verify-false` | `services/workshop/crapi/shop/views.py:148` | TLS certificate verification is turned off |
| P0 | `py/requests-verify-false` | `services/workshop/utils/jwt.py:54` | TLS certificate verification is turned off |
| P0 | `secret/private-key-pem` | `services/chatbot/certs/server.key:1` | Private key material committed to source |
| P0 | `secret/private-key-pem` | `services/community/certs/server.key:1` | Private key material committed to source |
| P0 | `secret/private-key-pem` | `services/gateway-service/server.key:1` | Private key material committed to source |
| P0 | `secret/private-key-pem` | `services/identity/src/main/resources/certs/server.key:1` | Private key material committed to source |
| P0 | `secret/private-key-pem` | `services/web/certs/server.key:1` | Private key material committed to source |
| P0 | `secret/private-key-pem` | `services/workshop/certs/server.key:1` | Private key material committed to source |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/pr-build.yml:35` | Third-party action pinned to a mutable ref: tj-actions/branch-names@v8 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/pr-build.yml:72` | Third-party action pinned to a mutable ref: docker/setup-buildx-action@v3 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/pr-build.yml:75` | Third-party action pinned to a mutable ref: docker/setup-qemu-action@v3 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/pr-build.yml:79` | Third-party action pinned to a mutable ref: docker/build-push-action@v3 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/pr-build.yml:90` | Third-party action pinned to a mutable ref: docker/build-push-action@v3 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/pr-build.yml:101` | Third-party action pinned to a mutable ref: docker/build-push-action@v3 |

