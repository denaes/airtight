# Benchmark: `fastapi/full-stack-fastapi-template`

[← All benchmark reports](README.md) · [Benchmark overview](../benchmark.md)

| Field | Value |
|---|---|
| Repository | [`fastapi/full-stack-fastapi-template`](https://github.com/fastapi/full-stack-fastapi-template) |
| Commit | `1924503` |
| Suite | `app` |
| Kind | `clean` |
| Note | official FastAPI + TS + Docker full-stack template |
| Airtight version | `v0.16.3` |
| Scan date | 2026-12-20 |
| Scan mode | `detect --no-config --offline --json .` (static deterministic rules) |
| Files scanned | 240 |
| Total findings | 60 |
| Priorities | P0: **1** · P1: 39 · P2: 16 · P3: 4 |

## Findings by pack

| Pack | Count |
|---|---:|
| `ci` | 24 |
| `compose` | 15 |
| `secret` | 13 |
| `container` | 7 |
| `py` | 1 |

## Findings by rule

| Rule | Count | Highest priority |
|---|---:|---|
| `ci/unpinned-third-party-action` | 23 | P1 |
| `compose/no-resource-limits` | 14 | P2 |
| `secret/env-file-tracked` | 13 | P1 |
| `container/unpinned-digest` | 3 | P3 |
| `container/runs-as-root` | 2 | P1 |
| `ci/self-hosted-runner` | 1 | P3 |
| `compose/docker-socket-mount` | 1 | P0 |
| `container/curl-pipe-shell` | 1 | P1 |
| `container/missing-healthcheck` | 1 | P2 |
| `py/random-for-secret` | 1 | P2 |

## Sample top findings (up to 25)

| Priority | Rule | Location | Message |
|---|---|---|---|
| P0 | `compose/docker-socket-mount` | `compose.yml:7` | Container mounts the Docker daemon control socket |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/bump-pre-commit-hooks.yml:30` | Third-party action pinned to a mutable ref: astral-sh/setup-uv@v10.4.0 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/bump-pre-commit-hooks.yml:39` | Third-party action pinned to a mutable ref: tiangolo/pr-submit@0.0.1 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/coverage-status.yml:22` | Third-party action pinned to a mutable ref: tiangolo/artifact-viewer@0.0.1 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/create-draft-release.yml:31` | Third-party action pinned to a mutable ref: astral-sh/setup-uv@v10.4.0 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/deploy.yml:26` | Third-party action pinned to a mutable ref: oven-sh/setup-bun@v2.2.0 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/deploy.yml:37` | Third-party action pinned to a mutable ref: astral-sh/setup-uv@v10.4.0 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/detect-conflicts.yml:17` | Third-party action pinned to a mutable ref: eps1lon/actions-label-merge-conflict@v3.1.0 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/issue-manager.yml:26` | Third-party action pinned to a mutable ref: tiangolo/issue-manager@0.8.1 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/playwright.yml:31` | Third-party action pinned to a mutable ref: dorny/paths-filter@v4.0.3 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/playwright.yml:57` | Third-party action pinned to a mutable ref: oven-sh/setup-bun@v2.2.0 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/playwright.yml:63` | Third-party action pinned to a mutable ref: mxschmitt/action-tmate@v3.24 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/playwright.yml:68` | Third-party action pinned to a mutable ref: astral-sh/setup-uv@v10.4.0 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/playwright.yml:104` | Third-party action pinned to a mutable ref: oven-sh/setup-bun@v2.2.0 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/playwright.yml:134` | Third-party action pinned to a mutable ref: re-actors/alls-green@v1.3.0 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/pre-commit.yml:41` | Third-party action pinned to a mutable ref: oven-sh/setup-bun@v2.2.0 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/pre-commit.yml:48` | Third-party action pinned to a mutable ref: astral-sh/setup-uv@v10.4.0 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/pre-commit.yml:72` | Third-party action pinned to a mutable ref: tiangolo/pr-push@0.0.4 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/pre-commit.yml:91` | Third-party action pinned to a mutable ref: pre-commit-ci/lite-action@v1.2.0 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/pre-commit.yml:111` | Third-party action pinned to a mutable ref: re-actors/alls-green@v1.3.0 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/prepare-release.yml:40` | Third-party action pinned to a mutable ref: astral-sh/setup-uv@v10.4.0 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/prepare-release.yml:55` | Third-party action pinned to a mutable ref: tiangolo/pr-submit@0.0.1 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/test-backend.yml:28` | Third-party action pinned to a mutable ref: astral-sh/setup-uv@v10.4.0 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/zizmor.yml:26` | Third-party action pinned to a mutable ref: zizmorcore/zizmor-action@v0.9.2 |
| P1 | `container/curl-pipe-shell` | `frontend/Dockerfile.playwright:8` | RUN pipes a downloaded script directly into a shell |

