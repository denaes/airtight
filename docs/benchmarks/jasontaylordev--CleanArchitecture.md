# Benchmark: `jasontaylordev/CleanArchitecture`

[← All benchmark reports](README.md) · [Benchmark overview](../benchmark.md)

| Field | Value |
|---|---|
| Repository | [`jasontaylordev/CleanArchitecture`](https://github.com/jasontaylordev/CleanArchitecture) |
| Commit | `daf46a6` |
| Suite | `app` |
| Kind | `clean` |
| Note | popular .NET Clean Architecture solution template |
| Airtight version | `v0.16.3` |
| Scan date | 2026-12-20 |
| Scan mode | `detect --no-config --offline --json .` (static deterministic rules) |
| Files scanned | 251 |
| Total findings | 3 |
| Priorities | P0: **0** · P1: 2 · P2: 1 · P3: 0 |

## Findings by pack

| Pack | Count |
|---|---:|
| `ci` | 2 |
| `js` | 1 |

## Findings by rule

| Rule | Count | Highest priority |
|---|---:|---|
| `ci/unpinned-third-party-action` | 2 | P1 |
| `js/cookie-insecure` | 1 | P2 |

## Sample top findings (up to 25)

| Priority | Rule | Location | Message |
|---|---|---|---|
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/release.yml:23` | Third-party action pinned to a mutable ref: nuget/setup-nuget@v4 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/release.yml:69` | Third-party action pinned to a mutable ref: NuGet/login@v1 |
| P2 | `js/cookie-insecure` | `src/Web/ClientApp-React/vite.config.ts:9` | Cookie sets secure false |

