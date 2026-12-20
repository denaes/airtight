# Benchmark: `terraform-aws-modules/terraform-aws-vpc`

[← All benchmark reports](README.md) · [Benchmark overview](../benchmark.md)

| Field | Value |
|---|---|
| Repository | [`terraform-aws-modules/terraform-aws-vpc`](https://github.com/terraform-aws-modules/terraform-aws-vpc) |
| Commit | `de96717` |
| Suite | `infra` |
| Kind | `clean` |
| Note | standard AWS VPC Terraform module |
| Airtight version | `v0.16.3` |
| Scan date | 2026-12-20 |
| Scan mode | `detect --no-config --offline --json .` (static deterministic rules) |
| Files scanned | 111 |
| Total findings | 16 |
| Priorities | P0: **0** · P1: 11 · P2: 0 · P3: 5 |

## Findings by pack

| Pack | Count |
|---|---:|
| `ci` | 16 |

## Findings by rule

| Rule | Count | Highest priority |
|---|---:|---|
| `ci/unpinned-third-party-action` | 11 | P1 |
| `ci/no-explicit-permissions` | 5 | P3 |

## Sample top findings (up to 25)

| Priority | Rule | Location | Message |
|---|---|---|---|
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/lock.yml:11` | Third-party action pinned to a mutable ref: dessant/lock-threads@v6 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/pr-title.yml:17` | Third-party action pinned to a mutable ref: amannn/action-semantic-pull-request@v6.1.1 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/pre-commit.yml:23` | Third-party action pinned to a mutable ref: clowdhaus/terraform-composite-actions/directories@v1.14.0 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/pre-commit.yml:35` | Third-party action pinned to a mutable ref: jaxxstorm/action-install-gh-release@v3.0.0 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/pre-commit.yml:68` | Third-party action pinned to a mutable ref: clowdhaus/terraform-min-max@v3.0.1 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/pre-commit.yml:74` | Third-party action pinned to a mutable ref: clowdhaus/terraform-composite-actions/pre-commit@v1.14.0 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/pre-commit.yml:83` | Third-party action pinned to a mutable ref: clowdhaus/terraform-composite-actions/pre-commit@v1.14.0 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/pre-commit.yml:97` | Third-party action pinned to a mutable ref: jaxxstorm/action-install-gh-release@v3.0.0 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/pre-commit.yml:157` | Third-party action pinned to a mutable ref: clowdhaus/terraform-min-max@v3.0.1 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/pre-commit.yml:166` | Third-party action pinned to a mutable ref: clowdhaus/terraform-composite-actions/pre-commit@v1.14.0 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/release.yml:45` | Third-party action pinned to a mutable ref: cycjimmy/semantic-release-action@v6.0.0 |
| P3 | `ci/no-explicit-permissions` | `.github/workflows/lock.yml:8` | No explicit permissions block, so the workflow inherits the repository default |
| P3 | `ci/no-explicit-permissions` | `.github/workflows/pr-title.yml:11` | No explicit permissions block, so the workflow inherits the repository default |
| P3 | `ci/no-explicit-permissions` | `.github/workflows/pre-commit.yml:14` | No explicit permissions block, so the workflow inherits the repository default |
| P3 | `ci/no-explicit-permissions` | `.github/workflows/release.yml:16` | No explicit permissions block, so the workflow inherits the repository default |
| P3 | `ci/no-explicit-permissions` | `.github/workflows/stale-actions.yaml:7` | No explicit permissions block, so the workflow inherits the repository default |

