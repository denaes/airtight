# Benchmark: `helm/examples`

[← All benchmark reports](README.md) · [Benchmark overview](../benchmark.md)

| Field | Value |
|---|---|
| Repository | [`helm/examples`](https://github.com/helm/examples) |
| Commit | `4888ba8` |
| Suite | `infra` |
| Kind | `clean` |
| Note | official Helm chart examples and templates |
| Airtight version | `v0.16.3` |
| Scan date | 2026-12-20 |
| Scan mode | `detect --no-config --offline --json .` (static deterministic rules) |
| Files scanned | 15 |
| Total findings | 7 |
| Priorities | P0: **0** · P1: 5 · P2: 0 · P3: 2 |

## Findings by pack

| Pack | Count |
|---|---:|
| `ci` | 7 |

## Findings by rule

| Rule | Count | Highest priority |
|---|---:|---|
| `ci/unpinned-third-party-action` | 5 | P1 |
| `ci/no-explicit-permissions` | 2 | P3 |

## Sample top findings (up to 25)

| Priority | Rule | Location | Message |
|---|---|---|---|
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/lint-test.yaml:14` | Third-party action pinned to a mutable ref: azure/setup-helm@v1 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/lint-test.yaml:21` | Third-party action pinned to a mutable ref: helm/chart-testing-action@v2.0.1 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/lint-test.yaml:35` | Third-party action pinned to a mutable ref: helm/kind-action@v1.0.0 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/release.yaml:22` | Third-party action pinned to a mutable ref: azure/setup-helm@v1 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/release.yaml:25` | Third-party action pinned to a mutable ref: helm/chart-releaser-action@v1.2.0 |
| P3 | `ci/no-explicit-permissions` | `.github/workflows/lint-test.yaml:6` | No explicit permissions block, so the workflow inherits the repository default |
| P3 | `ci/no-explicit-permissions` | `.github/workflows/release.yaml:9` | No explicit permissions block, so the workflow inherits the repository default |

