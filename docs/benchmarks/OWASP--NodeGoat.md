# Benchmark: `OWASP/NodeGoat`

[← All benchmark reports](README.md) · [Benchmark overview](../benchmark.md)

| Field | Value |
|---|---|
| Repository | [`OWASP/NodeGoat`](https://github.com/OWASP/NodeGoat) |
| Commit | `c5cb68a` |
| Suite | `app` |
| Kind | `vulnerable` |
| Note | OWASP teaching app, intentionally vulnerable |
| Airtight version | `v0.16.3` |
| Scan date | 2026-12-20 |
| Scan mode | `detect --no-config --offline --json .` (static deterministic rules) |
| Files scanned | 93 |
| Total findings | 15 |
| Priorities | P0: **3** · P1: 4 · P2: 4 · P3: 4 |

## Findings by pack

| Pack | Count |
|---|---:|
| `js` | 6 |
| `container` | 3 |
| `ci` | 2 |
| `compose` | 2 |
| `dep` | 1 |
| `secret` | 1 |

## Findings by rule

| Rule | Count | Highest priority |
|---|---:|---|
| `js/eval-dynamic` | 3 | P1 |
| `ci/no-explicit-permissions` | 2 | P3 |
| `compose/no-resource-limits` | 2 | P2 |
| `container/unpinned-digest` | 2 | P3 |
| `js/nosql-injection` | 2 | P0 |
| `container/missing-healthcheck` | 1 | P2 |
| `dep/wildcard-version` | 1 | P1 |
| `js/open-redirect` | 1 | P2 |
| `secret/private-key-pem` | 1 | P0 |

## Sample top findings (up to 25)

| Priority | Rule | Location | Message |
|---|---|---|---|
| P0 | `js/nosql-injection` | `app/data/allocations-dao.js:73` | NoSQL query document or $where expression constructed with unvalidated input |
| P0 | `js/nosql-injection` | `app/data/allocations-dao.js:78` | NoSQL query document or $where expression constructed with unvalidated input |
| P0 | `secret/private-key-pem` | `artifacts/cert/server.key:1` | Private key material committed to source |
| P1 | `dep/wildcard-version` | `package.json:50` | Dependency version is a wildcard |
| P1 | `js/eval-dynamic` | `app/routes/contributions.js:32` | Code is compiled and executed at runtime |
| P1 | `js/eval-dynamic` | `app/routes/contributions.js:33` | Code is compiled and executed at runtime |
| P1 | `js/eval-dynamic` | `app/routes/contributions.js:34` | Code is compiled and executed at runtime |
| P2 | `compose/no-resource-limits` | `docker-compose.yml:5` | Service sets no memory or CPU limits |
| P2 | `compose/no-resource-limits` | `docker-compose.yml:14` | Service sets no memory or CPU limits |
| P2 | `container/missing-healthcheck` | `Dockerfile:18` | Container defines EXPOSE, CMD, or ENTRYPOINT without a HEALTHCHECK instruction |
| P2 | `js/open-redirect` | `app/routes/index.js:72` | Redirect destination comes from request input |
| P3 | `ci/no-explicit-permissions` | `.github/workflows/e2e-test.yml:5` | No explicit permissions block, so the workflow inherits the repository default |
| P3 | `ci/no-explicit-permissions` | `.github/workflows/lint.yml:5` | No explicit permissions block, so the workflow inherits the repository default |
| P3 | `container/unpinned-digest` | `Dockerfile:1` | Base image is not pinned to a digest: node:12-alpine |
| P3 | `container/unpinned-digest` | `Dockerfile:7` | Base image is not pinned to a digest: node:12-alpine |

