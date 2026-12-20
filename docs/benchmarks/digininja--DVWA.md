# Benchmark: `digininja/DVWA`

[← All benchmark reports](README.md) · [Benchmark overview](../benchmark.md)

| Field | Value |
|---|---|
| Repository | [`digininja/DVWA`](https://github.com/digininja/DVWA) |
| Commit | `5c41a21` |
| Suite | `app` |
| Kind | `vulnerable` |
| Note | Damn Vulnerable Web Application (PHP/MySQL) |
| Airtight version | `v0.16.3` |
| Scan date | 2026-12-20 |
| Scan mode | `detect --no-config --offline --json .` (static deterministic rules) |
| Files scanned | 240 |
| Total findings | 33 |
| Priorities | P0: **9** · P1: 10 · P2: 8 · P3: 6 |

## Findings by pack

| Pack | Count |
|---|---:|
| `ci` | 9 |
| `js` | 9 |
| `php` | 9 |
| `ai` | 2 |
| `compose` | 2 |
| `container` | 2 |

## Findings by rule

| Rule | Count | Highest priority |
|---|---:|---|
| `php/command-exec` | 9 | P0 |
| `js/inner-html-assignment` | 6 | P2 |
| `ci/no-explicit-permissions` | 5 | P3 |
| `ci/unpinned-third-party-action` | 4 | P1 |
| `js/eval-dynamic` | 3 | P1 |
| `compose/no-resource-limits` | 2 | P2 |
| `ai/hidden-unicode-instructions` | 1 | P1 |
| `ai/mcp-unpinned-remote-server` | 1 | P1 |
| `container/runs-as-root` | 1 | P1 |
| `container/unpinned-digest` | 1 | P3 |

## Sample top findings (up to 25)

| Priority | Rule | Location | Message |
|---|---|---|---|
| P0 | `php/command-exec` | `vulnerabilities/api/src/HealthController.php:88` | Shell execution function invoked with dynamic variable arguments |
| P0 | `php/command-exec` | `vulnerabilities/exec/source/high.php:26` | Shell execution function invoked with dynamic variable arguments |
| P0 | `php/command-exec` | `vulnerabilities/exec/source/high.php:30` | Shell execution function invoked with dynamic variable arguments |
| P0 | `php/command-exec` | `vulnerabilities/exec/source/impossible.php:22` | Shell execution function invoked with dynamic variable arguments |
| P0 | `php/command-exec` | `vulnerabilities/exec/source/impossible.php:26` | Shell execution function invoked with dynamic variable arguments |
| P0 | `php/command-exec` | `vulnerabilities/exec/source/low.php:10` | Shell execution function invoked with dynamic variable arguments |
| P0 | `php/command-exec` | `vulnerabilities/exec/source/low.php:14` | Shell execution function invoked with dynamic variable arguments |
| P0 | `php/command-exec` | `vulnerabilities/exec/source/medium.php:19` | Shell execution function invoked with dynamic variable arguments |
| P0 | `php/command-exec` | `vulnerabilities/exec/source/medium.php:23` | Shell execution function invoked with dynamic variable arguments |
| P1 | `ai/hidden-unicode-instructions` | `README.fa.md:450` | Hidden zero-width or invisible Unicode characters detected in context or code |
| P1 | `ai/mcp-unpinned-remote-server` | `vulnerabilities/api/openapi.yml:10` | MCP server config auto-installs an unpinned package or connects over plaintext HTTP |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/docker-image.yml:15` | Third-party action pinned to a mutable ref: docker/setup-qemu-action@v3 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/docker-image.yml:18` | Third-party action pinned to a mutable ref: docker/setup-buildx-action@v3 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/docker-image.yml:21` | Third-party action pinned to a mutable ref: docker/login-action@v3 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/shiftleft-analysis.yml:23` | Third-party action pinned to a mutable ref: ShiftLeftSecurity/scan-action@v1.3.0 |
| P1 | `container/runs-as-root` | `Dockerfile:1` | Final image stage never sets USER, so the container runs as root |
| P1 | `js/eval-dynamic` | `vulnerabilities/javascript/source/high_unobfuscated.js:83` | Code is compiled and executed at runtime |
| P1 | `js/eval-dynamic` | `vulnerabilities/javascript/source/high_unobfuscated.js:84` | Code is compiled and executed at runtime |
| P1 | `js/eval-dynamic` | `vulnerabilities/javascript/source/high.js:1` | Code is compiled and executed at runtime |
| P2 | `compose/no-resource-limits` | `compose.yml:11` | Service sets no memory or CPU limits |
| P2 | `compose/no-resource-limits` | `compose.yml:33` | Service sets no memory or CPU limits |
| P2 | `js/inner-html-assignment` | `vulnerabilities/authbypass/authbypass.js:43` | innerHTML is assigned a value that is not a constant string |
| P2 | `js/inner-html-assignment` | `vulnerabilities/authbypass/authbypass.js:45` | innerHTML is assigned a value that is not a constant string |
| P2 | `js/inner-html-assignment` | `vulnerabilities/authbypass/authbypass.js:47` | innerHTML is assigned a value that is not a constant string |
| P2 | `js/inner-html-assignment` | `vulnerabilities/authbypass/authbypass.js:49` | innerHTML is assigned a value that is not a constant string |

