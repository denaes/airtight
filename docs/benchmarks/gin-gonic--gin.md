# Benchmark: `gin-gonic/gin`

[← All benchmark reports](README.md) · [Benchmark overview](../benchmark.md)

| Field | Value |
|---|---|
| Repository | [`gin-gonic/gin`](https://github.com/gin-gonic/gin) |
| Commit | `fb80bbd` |
| Suite | `app` |
| Kind | `clean` |
| Note | high-performance Go web framework |
| Airtight version | `v0.16.3` |
| Scan date | 2026-12-20 |
| Scan mode | `detect --no-config --offline --json .` (static deterministic rules) |
| Files scanned | 130 |
| Total findings | 11 |
| Priorities | P0: **0** · P1: 6 · P2: 4 · P3: 1 |

## Findings by pack

| Pack | Count |
|---|---:|
| `ci` | 5 |
| `go` | 5 |
| `secret` | 1 |

## Findings by rule

| Rule | Count | Highest priority |
|---|---:|---|
| `ci/unpinned-third-party-action` | 5 | P1 |
| `go/tls-insecure-skip-verify` | 4 | P2 |
| `go/bind-all-interfaces` | 1 | P3 |
| `secret/private-key-pem` | 1 | P1 |

## Sample top findings (up to 25)

| Priority | Rule | Location | Message |
|---|---|---|---|
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/gin.yml:26` | Third-party action pinned to a mutable ref: golangci/golangci-lint-action@v9 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/gin.yml:83` | Third-party action pinned to a mutable ref: codecov/codecov-action@v7 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/goreleaser.yml:23` | Third-party action pinned to a mutable ref: goreleaser/goreleaser-action@v7 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/trivy-scan.yml:29` | Third-party action pinned to a mutable ref: aquasecurity/trivy-action@v0.36.0 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/trivy-scan.yml:46` | Third-party action pinned to a mutable ref: aquasecurity/trivy-action@v0.36.0 |
| P1 | `secret/private-key-pem` | `testdata/certificate/key.pem:1` | Private key material committed to source |
| P2 | `go/tls-insecure-skip-verify` | `gin_integration_test.go:38` | TLS certificate validation is disabled via InsecureSkipVerify: true |
| P2 | `go/tls-insecure-skip-verify` | `gin_test.go:193` | TLS certificate validation is disabled via InsecureSkipVerify: true |
| P2 | `go/tls-insecure-skip-verify` | `gin_test.go:316` | TLS certificate validation is disabled via InsecureSkipVerify: true |
| P2 | `go/tls-insecure-skip-verify` | `gin_test.go:430` | TLS certificate validation is disabled via InsecureSkipVerify: true |
| P3 | `go/bind-all-interfaces` | `context_test.go:3683` | Service is configured to bind to all network interfaces (0.0.0.0 or wildcard port) |

