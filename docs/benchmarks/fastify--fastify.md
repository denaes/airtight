# Benchmark: `fastify/fastify`

[← All benchmark reports](README.md) · [Benchmark overview](../benchmark.md)

| Field | Value |
|---|---|
| Repository | [`fastify/fastify`](https://github.com/fastify/fastify) |
| Commit | `780cf49` |
| Suite | `app` |
| Kind | `clean` |
| Note | actively maintained Node.js HTTP framework |
| Airtight version | `v0.16.3` |
| Scan date | 2026-12-20 |
| Scan mode | `detect --no-config --offline --json .` (static deterministic rules) |
| Files scanned | 399 |
| Total findings | 1 |
| Priorities | P0: **0** · P1: 0 · P2: 1 · P3: 0 |

## Findings by pack

| Pack | Count |
|---|---:|
| `js` | 1 |

## Findings by rule

| Rule | Count | Highest priority |
|---|---:|---|
| `js/unbounded-decompression` | 1 | P2 |

## Sample top findings (up to 25)

| Priority | Rule | Location | Message |
|---|---|---|---|
| P2 | `js/unbounded-decompression` | `test/stream.2.test.js:44` | Decompression API invoked without maxOutputLength limit |

