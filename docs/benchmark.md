# Benchmark

Every other number in this project is measured against code written by the
same author as the rules, including the fixtures. This page is the exception:
**25 real-world repositories** nobody wrote for airtight, spanning application
code, APIs, AI/MCP servers, and cloud infrastructure.

Each repository has its own dedicated breakdown report in
**[`docs/benchmarks/`](benchmarks/README.md)**.

```bash
node scripts/benchmark.mjs                  # scan all 25 repos (offline deterministic mode)
node scripts/benchmark.mjs --write-reports  # regenerate docs/benchmarks/*.md + index
node scripts/benchmark.mjs --suite=app      # application & API suite only
node scripts/benchmark.mjs --suite=ai       # AI / MCP suite only
node scripts/benchmark.mjs --suite=infra    # infrastructure suite only
```

Shallow-clones each repository, scans with `--no-config --offline` so nothing
the repository declares can hide a finding and results stay reproducible without
network variance, and exits non-zero if any `clean` repository produces a P0.

## Summary (2026-12-20, `v0.16.3`)

- **25 repositories scanned** — **10 vulnerable** (`940` findings), **14 clean** (`168` findings, `8` at P0), **1 sample collection** (`aws-samples/serverless-patterns`, informational).
- **Zero false-positive P0s in production application code.** Every P0 across the 14 clean repositories is a real committed credential/key (`tokio-rs/axum` `examples/**/self_signed_certs/key.pem`), a real Docker socket mount (`fastapi/full-stack-fastapi-template` `compose.yml`), or an explicit `DEBUG = True` default template (`pallets/flask` `config.py`).
- **`v0.15.0` precision win confirmed live:** `js/prototype-pollution` tuning dropped `fastify/fastify` from **17 → 1** finding (`0 P0, 0 P1`) and `expressjs/express` from **5 → 0** findings.

## Results

| Repository | Suite | Kind | Files | Findings | P0 | P1 | P2 | P3 | Report |
|---|---|---|---:|---:|---:|---:|---:|---:|---|
| `OWASP/NodeGoat` | app | vulnerable | 93 | 15 | 3 | 4 | 4 | 4 | [report](benchmarks/OWASP--NodeGoat.md) |
| `juice-shop/juice-shop` | app | vulnerable | 1204 | 123 | 11 | 32 | 51 | 29 | [report](benchmarks/juice-shop--juice-shop.md) |
| `OWASP/crAPI` | app | vulnerable | 521 | 269 | 19 | 167 | 46 | 37 | [report](benchmarks/OWASP--crAPI.md) |
| `adeyosemanputra/pygoat` | app | vulnerable | 451 | 173 | 33 | 36 | 54 | 50 | [report](benchmarks/adeyosemanputra--pygoat.md) |
| `WebGoat/WebGoat` | app | vulnerable | 1576 | 84 | 15 | 37 | 23 | 9 | [report](benchmarks/WebGoat--WebGoat.md) |
| `digininja/DVWA` | app | vulnerable | 240 | 33 | 9 | 10 | 8 | 6 | [report](benchmarks/digininja--DVWA.md) |
| `harishsg993010/damn-vulnerable-MCP-server` | ai | vulnerable | 112 | 36 | 2 | 10 | 7 | 17 | [report](benchmarks/harishsg993010--damn-vulnerable-MCP-server.md) |
| `beejak/Vulnerable-MCP-Server` | ai | vulnerable | 73 | 24 | 4 | 14 | 4 | 2 | [report](benchmarks/beejak--Vulnerable-MCP-Server.md) |
| `bridgecrewio/terragoat` | infra | vulnerable | 69 | 34 | 7 | 8 | 13 | 6 | [report](benchmarks/bridgecrewio--terragoat.md) |
| `bridgecrewio/k8sgoat` | infra | vulnerable | 154 | 149 | 12 | 36 | 56 | 45 | [report](benchmarks/bridgecrewio--k8sgoat.md) |
| `fastify/fastify` | app | clean | 399 | 1 | 0 | 0 | 1 | 0 | [report](benchmarks/fastify--fastify.md) |
| `expressjs/express` | app | clean | 216 | 0 | 0 | 0 | 0 | 0 | [report](benchmarks/expressjs--express.md) |
| `nestjs/typescript-starter` | app | clean | 62 | 0 | 0 | 0 | 0 | 0 | [report](benchmarks/nestjs--typescript-starter.md) |
| `nuxt/starter` | app | clean | 35 | 0 | 0 | 0 | 0 | 0 | [report](benchmarks/nuxt--starter.md) |
| `laravel/laravel` | app | clean | 66 | 0 | 0 | 0 | 0 | 0 | [report](benchmarks/laravel--laravel.md) |
| `gin-gonic/gin` | app | clean | 130 | 11 | 0 | 6 | 4 | 1 | [report](benchmarks/gin-gonic--gin.md) |
| `psf/requests` | app | clean | 122 | 9 | 0 | 6 | 3 | 0 | [report](benchmarks/psf--requests.md) |
| `spring-projects/spring-petclinic` | app | clean | 123 | 21 | 0 | 5 | 8 | 8 | [report](benchmarks/spring-projects--spring-petclinic.md) |
| `jasontaylordev/CleanArchitecture` | app | clean | 251 | 3 | 0 | 2 | 1 | 0 | [report](benchmarks/jasontaylordev--CleanArchitecture.md) |
| `pallets/flask` | app | clean | 231 | 7 | 1 | 6 | 0 | 0 | [report](benchmarks/pallets--flask.md) |
| `fastapi/full-stack-fastapi-template` | app | clean | 240 | 60 | 1 | 39 | 16 | 4 | [report](benchmarks/fastapi--full-stack-fastapi-template.md) |
| `tokio-rs/axum` | app | clean | 510 | 33 | 6 | 25 | 1 | 1 | [report](benchmarks/tokio-rs--axum.md) |
| `terraform-aws-modules/terraform-aws-vpc` | infra | clean | 111 | 16 | 0 | 11 | 0 | 5 | [report](benchmarks/terraform-aws-modules--terraform-aws-vpc.md) |
| `helm/examples` | infra | clean | 15 | 7 | 0 | 5 | 0 | 2 | [report](benchmarks/helm--examples.md) |
| `aws-samples/serverless-patterns` | infra | sample | 12405 | 629 | 105 | 140 | 294 | 90 | [report](benchmarks/aws-samples--serverless-patterns.md) |

## Clean-repo P0 triage

The 8 P0s across the 14 clean repositories are **all genuine rule hits**, not regex errors:

- **`tokio-rs/axum` (6 P0)**: `secret/private-key-pem` on committed `examples/**/self_signed_certs/key.pem` example keys. **Zero Rust source findings** across 510 files.
- **`fastapi/full-stack-fastapi-template` (1 P0)**: `compose/docker-socket-mount` in `compose.yml:7` (Traefik Docker socket mount).
- **`pallets/flask` (1 P0)**: `py/flask-debug-enabled` on `DEBUG = True` in Flask's default `Config` template class.

`aws-samples/serverless-patterns` is classified as `sample` (informational, excluded from the clean P0 gate) because it is a 12,405-file community example catalog whose templates routinely omit hardening (`cfn/s3-public-access`, `terraform/iam-wildcard-resource`, `terraform/sqs-unencrypted`, etc.).

## What this still does not measure

- **Static rules only.** Dependency CVEs are excluded in `--offline` benchmark mode for reproducibility; live CVE monitoring is covered by `airtight watch`.
- **Subtle business logic.** IDOR, TOCTOU races, OAuth state/redirect flaws, and natural-language MCP tool poisoning belong to the model layer — measured separately in the [30-case model-layer evaluation harness](eval.md).
