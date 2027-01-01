# Changelog

All notable changes to Airtight are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.19.0] - 2027-01-01

### Added
- **3 new deterministic rules (268 total, 198 immediate)** with full flag/pass fixture corpora:
  - `ai/mcp-oauth-missing-issuer-binding`: flags MCP OAuth metadata discovery and client providers omitting explicit `expectedIssuer`/`issuer` binding (`CVE-2026-104850` / `CVE-2026-115563`, advisory).
  - `java/xslt-insecure-transformer`: flags `ACCESS_EXTERNAL_STYLESHEET`/`ACCESS_EXTERNAL_DTD` left non-empty and Saxon `ALLOW_EXTERNAL_FUNCTIONS = true` (W3C Nu HTML Checker bug class, `GHSA-h42g-x9f9-rgvr`).
  - `js/trust-forwarded-for-rate-limit`: flags rate-limit and auth-attempt keys directly reading client-spoofable `X-Forwarded-For`, `X-Real-IP`, or `X-Client-IP` headers (Cloud Commander `CVE-2026-163937`, advisory).
- **MCP SDK OAuth floor check in `airtight vet` (`engine/src/vet.mjs`)**: warns on vulnerable `@modelcontextprotocol/sdk` / `@modelcontextprotocol/client` (`1.12.0–1.30.x`, `2.0–2.1.x`) and Python `mcp` (`1.9.1–1.29.x`, `2.0–2.1.x`) versions in `package.json` and `requirements*.txt` (`vet/mcp-sdk-oauth-redirect`).
- **Expanded model-layer evaluation suite (`eval/`)**: grew from 30 → 38 cases (19 rule-blind vulnerabilities + 19 matched decoys) with pairs for AI-Hulud `folderOpen`, MCP OAuth metadata redirect, Saxon XSLT `data:` URI RCE, and `X-Forwarded-For` rate-limit bypass.

### Fixed
- **Scheduled CI benchmark baseline (`scripts/benchmark.mjs`)**: added explicit per-repo `expectedP0` baselines for the three triaged clean repos (`tokio-rs/axum`: 6, `fastapi/full-stack-fastapi-template`: 1, `pallets/flask`: 1) so scheduled CI fails only on new P0 regressions; JSON output adds `expectedP0` and `p0Regression`.
- **Node 24 GitHub Actions runtime (`.github/workflows/ci.yml`, `release.yml`, `action.yml`)**: bumped pinned SHAs to `actions/checkout@v7.0.1` (`3d3c42e...`) and `actions/setup-node@v7.2.0` (`8fccf15...`).

## [0.18.0] - 2026-12-27

### Added
- **5 new deterministic rules (265 total, 197 immediate)** with full flag/pass fixture corpora:
  - `ai/agent-hook-suspicious-exec`: flags `.claude/settings*.json`, `.gemini/settings.json`, and `.cursor/hooks*.json` hooks running download-to-shell, `base64 -d`, encoded PowerShell, inline interpreter network/exec/read, or credential exfiltration (AI-Hulud campaign).
  - `ai/vscode-folder-open-task`: flags `.vscode/tasks.json` tasks configured with `"runOn": "folderOpen"` (advisory).
  - `dotnet/web-config-hardcoded-machinekey`: detects hardcoded hex ASP.NET `validationKey`/`decryptionKey` values (redacted, NemesIIS `CVE-2026-142748` post-patch persistence vector).
  - `dotnet/web-config-debug-or-errors`: flags ASP.NET `debug="true"` and `<customErrors mode="Off">` (advisory).
  - `dotnet/legacy-net-framework-target`: flags legacy `.NET Framework 4.x` targets (`targetFramework="4.x"`, `TargetFrameworkVersion`, `net4*`) exposed to classic ASP.NET/IIS advisories (advisory).
- **Cursor `.mdc` rule coverage**: extended `ai/skill-exfiltration-directive`, `ai/indirect-prompt-injection`, `ai/hidden-unicode-instructions`, `vet.mjs`, and `shield.mjs` to scan `**/*.mdc` files; allowed `.vscode` and `.gemini` in `vet.mjs` workspace walks.
- **Guard self-protection (`engine/src/guard.mjs`)**: added `guard/write-agent-autostart` blocking writes to `.claude/settings*.json`, `.gemini/settings.json`, `.cursor/hooks*.json`, `.vscode/tasks.json`, `.cursor/rules/*.mdc`, and `.cursorrules` when content contains `folderOpen`, suspicious execution, or credential exfiltration (benign edits remain allowed).

### Fixed
- **OpenAPI/Swagger exclusion in `ai/mcp-unpinned-remote-server` (`engine/rules/ai.yaml`)**: excluded `openapi.{yml,yaml,json}`, `swagger.{yml,yaml,json}`, and `*.openapi.*` so non-MCP API specs no longer trigger plaintext MCP URL warnings.
- **Word boundaries in `shield.mjs` `instruction-override` `notRegex`**: added `\b` boundaries around `attack`, `example`, `airtight`, `detection`, `vulnerability`, `evidence`, and `finding` so substrings like `attacker.test` no longer suppress prompt-injection alerts.

## [0.17.0] - 2026-12-20

### Added
- **Expanded model-layer evaluation suite (`eval/`)**: grew from 10 → 30 cases (15 rule-blind vulnerabilities + 15 matched decoys), refreshed `eval/promptfoo.yaml`, and added `computeMetrics()` (precision/recall/F1) in `scripts/eval-review.mjs`.
- **25-repository benchmark with per-repo reports (`scripts/benchmark.mjs`, `docs/benchmarks/`)**: expanded to 25 repos across `app`, `ai`, and `infra` suites (10 vulnerable, 14 clean, 1 informational sample collection), added `--suite=ai`, `--write-reports`, and reproducible `--offline` default mode, switched `pygoat/pygoat` to `adeyosemanputra/pygoat`, reclassified `aws-samples/serverless-patterns` as `sample`, and generated dedicated breakdown reports in `docs/benchmarks/<owner>--<repo>.md` plus `docs/benchmarks/README.md`.

### Fixed
- **Taint precision (`engine/src/taint.mjs`)**: ignored multi-line block comments and quote-aware inline comments, and cleared taint on anchored pure sanitizer calls and safe literal overwrites.
- **`ai/mcp-unpinned-remote-server` false positive (`engine/rules/ai.yaml`)**: prevented `npx -y` matching from skipping across a pinned package (such as `@acme/mcp-docs@2.4.1`) onto a later relative directory argument (`./docs` or `data/docs`), caught by the new `eval/cases/decoy-07-mcp-scoped-pinned.yaml` decoy.

## [0.16.3] - 2026-12-19

### Fixed
- **Pure OIDC Trusted Publishing (`release.yml`)**: removed the unused `NPM_TOKEN` env var and made GitHub Release creation/upload idempotent (`--clobber`) for re-runs.

## [0.16.2] - 2026-12-19

### Fixed
- **Release tarball staging (`release.yml`)**: write release tarball and `.sha256` checksum into `$RUNNER_TEMP` so `prepublishOnly` sees a clean git working tree during `npm publish`.
- **OIDC preflight check (`scripts/preflight.mjs`)**: recognize GitHub Actions OIDC Trusted Publishing (`GITHUB_ACTIONS` + `ACTIONS_ID_TOKEN_REQUEST_URL`) instead of requiring `npm whoami` inside `prepublishOnly`.

## [0.16.1] - 2026-12-19

### Fixed
- **Release workflow (`release.yml`)**: run `npm run gen:secrets` and `npm run build:rules` before `npm run audit:progress` so gitignored demo fixture files exist when verifying `demo/expected-findings.txt`.
- **npm OIDC Trusted Publishing (`release.yml`)**: removed `registry-url` from `actions/setup-node` (which wrote a placeholder `NODE_AUTH_TOKEN` and triggered `always-auth` warnings during OIDC publishing), reordered GitHub Release creation before npm publish, and added clean `NPM_TOKEN` fallback support.

## [0.16.0] - 2026-12-19

### Added
- **Pre-install MCP/skill/plugin vetting (`airtight vet` / `airtight_vet` / `skill/reference/vet.md`)**: strictly static, read-only scanner (`engine/src/vet.mjs`) checking MCP configs and tool schemas (raw shell binaries, root filesystem args, unpinned `npx -y`/`uvx --yes`/`bunx -y`, plaintext HTTP endpoints, redacted plaintext env secrets, risky tool names, prompt injection inside descriptions), `package.json` lifecycle scripts and floating dependencies, `shield` prompt-poisoning checks, and `ai`/`dep`/`secret`/`ci` rule packs. Emits `PASS`/`REVIEW`/`BLOCK` verdicts and `0-100` risk scores in `text`, `json`, and `compact` formats.
- **Shadow-AI config inventory (`airtight vet --inventory [--home]`)**: discovers workspace (and optional user-level) MCP configs, skills, instruction files, harness settings, and IDE extensions with per-asset risk grades and redacted secret counts.
- **Real `PreToolUse` guardrail hook (`engine/src/hook.mjs`, `engine/src/hooks-admin.mjs`, `airtight hooks pretool <on|off|status>`)**: enforces `evaluateGuard()` outside the model prompt before `Bash`, `Write`, `Edit`, `MultiEdit`, and `WebFetch` tool calls, denying destructive shell commands, credential exfiltration, VCS/SSH tampering, and cloud-metadata SSRF while remaining opt-in and fail-open.
- **OIDC Trusted Publishing & SLSA provenance release workflow (`.github/workflows/release.yml`)**: on `v*.*.*` tags, verifies audit/tests/self-scan, generates SHA-256 checksums, attaches SLSA provenance via `actions/attest-build-provenance`, publishes to npm via OIDC (`npm publish --provenance`) with zero long-lived tokens, and creates the GitHub Release.
- **MCP & skill surface**: added 16th MCP tool (`airtight_vet`) and 20th skill command (`vet`).

## [0.15.0] - 2026-12-19

### Added
- **6 new deterministic rules (260 total, 195 immediate)** with full flag/pass fixture corpora:
  - `ci/secret-log-mask-bypass`: detects shell steps encoding/transforming `${{ secrets.* }}` (`base64`, `xxd`, `od`, `rev`, `sed`, `tr`, `cut`, `awk`) or sending them via `curl`/`wget`/`nc` (HCSEC-2026-64).
  - `ci/reusable-workflow-unpinned`: flags job-level reusable workflow calls pinned to mutable tags or branches instead of 40-char commit SHAs.
  - `terraform/module-unpinned-git`: flags Terraform `module` git sources lacking a full 40-char `?ref=<sha>` pin.
  - `k8s/ingress-nginx-auth-tls-collision`: flags `nginx.ingress.kubernetes.io/auth-tls-secret` containing dots vulnerable to dot-to-dash CA collision (`CVE-2026-114638`), enabled by quoted dotted-key support in `engine/src/match/path.mjs`.
  - `dep/pypi-setup-exec-hook`: detects `setup.py` `cmdclass` overrides on `install`/`develop`/`egg_info`.
  - `ai/mcp-plaintext-env-secret`: detects literal secret values embedded in MCP server `"env"` blocks instead of `${VAR}` references (redacted).
- **Test-path reporting for Go malware signatures**: added `tests: report` to `go/env-exfiltration` and `go/steal-credential-file` so malicious `*_test.go` files are never downranked silently.
- **Terraform & GitHub Actions pin hygiene in `watch` (`engine/src/pin-watch.mjs`)**: checks unpinned/unbounded providers, missing `.terraform.lock.hcl`, unpinned modules, and mutable GitHub Action / reusable workflow refs (not CVE matching). Opt out via `--no-pins` / `noPins` in MCP.
- **8 new mechanical fixers (`engine/src/fix.mjs`)**: `k8s/allow-privilege-escalation`, `k8s/privileged-container`, `k8s/writable-root-filesystem`, `terraform/rds-unencrypted`, `terraform/ebs-unencrypted`, `terraform/kms-rotation-disabled`, `terraform/rds-publicly-accessible`, and `rust/tls-insecure-skip-verify`.
- **CISO/CIO `watch` & `attest` rollups**: added per-item `exposureWindowDays` and `forensicTriageRequired` flags, `summary.bod2604` compliance posture, multi-repo `portfolio` rollup with cross-target `sharedRisks` vendor/control-plane concentration, and automatic `watchSummary` snapshots in `controls export` (`engine/src/controls.mjs`).

### Fixed
- **Tightened `js/prototype-pollution` precision**: scoped the generic 2D bracket-assignment branch to merge/target identifiers and nested key-path expressions so routine matrix/cache/route/header assignments no longer trigger false positives.

## [0.14.0] - 2026-12-19

### Added
- **Expanded lockfile ecosystem coverage (`engine/src/lockfile.mjs`, `engine/src/sbom.mjs`, `engine/src/watch.mjs`)**: Added parsers for `uv.lock` (PyPI), `Pipfile.lock` (PyPI with prod/dev scope), `bun.lock` (npm JSONC), `composer.lock` (Packagist with prod/dev scope), `Gemfile.lock` (RubyGems), `pom.xml` (Maven with local `<properties>` resolution and test scope), `build.gradle` / `build.gradle.kts` / `gradle.lockfile` (Maven), and `packages.lock.json` (NuGet v1/v2 with direct/transitive tagging). Updated `toPurl()` in CycloneDX SBOM generation and upgrade hints in `watch`. `detectLockfiles()` now also discovers `requirements-*.txt`.
- **Import-level reachability in `airtight watch` (`engine/src/reachability.mjs`)**: Classifies advisories as `imported-prod` (with `file:line` evidence), `imported-test-only`, `transitive-only`, `not-imported`, or `unknown`, without claiming call-graph exploitability proof or suppressing advisories. Added `--no-reachability` and `byReachability` summary counts.
- **`airtight_watch` MCP tool (`engine/src/mcp.mjs`)**: Exposed `watch` over stdio MCP (15 tools total), and added optional `offline` flag to `airtight_detect`.
- **GitHub Action `watch` support (`action.yml`)**: Added `command` (`detect`/`watch`), `offline`, `require-advisories`, `fail-on`, `exposure`, and `watch-state` inputs, writing watch markdown reports to `GITHUB_STEP_SUMMARY`, and bumped Node runtime to `24`.
- **`watch` skill command and playbook (`skill/reference/watch.md`)**: Registered `watch` in `SKILL.src.md` and `command-metadata.json`.

## [0.13.1] - 2026-12-13

### Documentation
- Added `airtight watch` usage and shell setup instructions (`zsh`, `bash`, `fish`) to `README.md`.

## [0.13.0] - 2026-12-13

### Added
- **`airtight watch`**: dependency CVE monitoring for a repo or a declared stack (`--component`, `--sbom`). Produces a ranked, de-duplicated list of action items (target version, command, why it ranks where it does), a delta against the previous run (new, worsened, resolved), and an explicit coverage section. Ranking uses severity, EPSS, CISA KEV, declared exposure and dev/prod scope, with SLA clocks. Scheduling and delivery are left to the caller (cron, CI, an agent); `--fail-on` and `--require-advisories` set the exit code. See `docs/watch.md`.
- **Runtime, image and managed-service lifecycle in `watch`**: reads Terraform (EKS, RDS/Aurora, OpenSearch/Elasticsearch, Lambda runtimes, with `var.x` resolved from defaults and `.tfvars`), Dockerfiles, compose/Kubernetes `image:` and runtime pin files, and reports end of life, paid extended support, approaching end of life and patch lag from endoflife.date. Lifecycle data only, not CVE matching; unresolved items are listed. `--no-components` opts out.
- `watch` reads **SST and Pulumi TypeScript infrastructure** (Aurora/RDS, ElastiCache, OpenSearch, EKS, Lambda runtimes, image constants), `mise.toml` tool pins, **AWS Lambda** runtimes (Terraform, SST, SAM/CloudFormation, Lambda base images) and **Apache Airflow** (images and the `apache-airflow` package), plus support status for Django, NestJS, Ember, React and Angular. Infrastructure with no version written down is reported as not pinned.
- `watch` derives **internet exposure per target** from infrastructure files (SST/Pulumi public load balancers, static sites, routers and open ingress; Terraform load balancers, function URLs, CloudFront, API Gateway and security groups; Kubernetes and CloudFormation ingress), shows the file and line as evidence, lets `.airtight/assets.json` declare `internal`, and reports a target turning internet-facing as `worsened`. No evidence is `unknown`, never `internal`. `--exposure` still overrides.
- `detect --offline`, `--require-advisories`, `--osv-timeout`; advisory coverage is printed on every run and included in JSON (`advisories`) and SARIF (`properties.advisoryCoverage`).

### Fixed
- **Dependency advisories were never reported.** `detect` called the async OSV lookup without `await`, and the resulting TypeError was swallowed by the fail-open handler, so no run ever reported an advisory and none said so. The same missing `await` was in the MCP `airtight_detect` tool.
- **A `pnpm-lock.yaml` written as two YAML documents (pnpm 10+) was read as empty**, with no warning. Both documents are now read, and a lockfile that yields no packages is reported as unread (in `watch` and in `detect`'s coverage line).
- **A Terraform bare boolean (`internal = true`) read as unresolved**, which would have made an internal load balancer look public.
- **One vulnerability was counted several times**: OSV publishes GHSA, PYSEC and CVE records for a single issue, and the same advisory was reported once per lockfile. Records that reference each other are now one advisory (highest severity, highest fix, every id kept as an alias).
- **OSV `querybatch` returns only advisory ids**, so severity, summary, CWE and fix version were all defaults even for a working lookup. Full records are now fetched (and cached) per advisory, and batch results are paged to the end.
- The fix version shown is the one for the release line in use rather than the first fix listed; CVSS vector strings are scored instead of defaulting to medium.
- The advisory cache never expired, so an unchanged lockfile could not pick up newly published advisories. Entries now carry a fetch time and are refetched after 6 hours.
- Advisory lookup scanned the working directory's lockfiles instead of the scanned paths, and ignored `--since`.
- `.airtight/` is excluded from `--since` scans (the cache would otherwise be scanned as source).
- `dep/wildcard-version` matched any JSON key with the value `x`, `latest` or `*` (descriptions, keywords, engines); it is now limited to dependency sections.
- This repository's own `esbuild` dev dependency (GHSA-67mh-4wv8-2f99) is upgraded to a fixed version, found by the repaired lookup.

## [0.11.0] - 2026-11-13

### Added
- **Incremental Git Diff Hunk Scanner (`airtight diff` / `airtight_check_diff`)**: Evaluates *only* uncommitted working-tree or staged (`--staged`) git diff hunks (`@@ -a,b +c,d @@`) plus untracked files so coding agents can verify their latest edits in milliseconds without noise from pre-existing repository debt. Automatically attaches `fixAvailable` and a dry-run unified `suggestedFixDiff` when a mechanical fixer exists.
- **Pre-Edit Security Invariant & Context Generator (`airtight guide` / `airtight_guide`)**: Synthesizes deterministic security invariants, forbidden sinks (that would trigger the edit hook), and idiomatic secure patterns *before* an agent writes code across 12 security domains (`sql`, `auth`, `oauth`, `tenancy`, `upload`, `ssrf`, `shell`, `llm`, `state`, `crypto`, `xss`, `iac`) and 7 auto-detected frameworks (`express`, `nextjs`, `fastapi`, `django`, `flask`, `gin`, `spring`).
- **Token-Optimized Agent Output (`--compact` / `--agent` / `format: "compact"`)**: Single-line, zero-fluff reporting (`[PRIORITY/SEVERITY] file:line rule-id (CWE) [taint: ...] [FIXABLE] — fix`) across `detect`, `diff`, `guide`, `findings list`, `correlate`, `shield`, and MCP tools, reducing LLM context window consumption by ~85% while preserving full secret-vault redaction guarantees.

### Changed
- **20x Faster Cross-File Taint Analysis (`engine/src/taint.mjs`)**: Indexed global function declarations in an $O(1)$ reverse map, filtered non-code files (`CODE_EXTS`), added language keyword filtering and substring pre-checks before regex compilation, and cached split file lines, reducing whole-repository scan latency from ~44s to ~2.2s.

## [0.10.0] - 2026-10-31

### Added
- **Self-Healing AST & Pattern Fix Engine (`airtight fix`)**: Automated multi-pass surgical remediation engine for SQL query parameterization (`js/pg-sql-concat`, `py/sql-string-concat`), command injection prevention (`js/child-process-exec`), and missing HTTP cookie security flags (`js/express-cookie-missing-httponly`), featuring syntax validation, rollback, and dry-run git-compatible unified diffs.
- **Agent Memory & Context Shield (`airtight shield` / `airtight_shield`)**: Proactive defense scanning and sanitization for agent prompts, instructions, context memory, and ingested data. Detects indirect prompt injection, hidden Unicode tag instructions, system prompt overrides, and data exfiltration traps before feeding into LLMs.
- **Interactive Terminal Security Dashboard (`airtight dashboard` / `ui`)**: Dependency-free full-screen ANSI terminal UI providing live real-time filtering, attack surface mapping, exposure correlation, control compliance status, and priority triage.
- **Agent Tool Execution Guardrails (`airtight guard` / `airtight_guard`)**: Standalone tool proxy and middleware evaluating agent-proposed shell commands, file modifications, and API calls against strict, deterministic security boundaries (read-only directories, sensitive environment variable inspection, egress locking).
- **Native Language Server Protocol (LSP 3.17) Engine (`airtight lsp`)**: Native stdio LSP server delivering sub-15ms security diagnostics, 1-click QuickFix code actions, and cross-file taint hover tooltips to VS Code, Neovim, Zed, Cursor, and Sublime.
- **AI Security Pack Expansion**: Added deterministic rules `ai/indirect-prompt-injection` and `ai/hidden-unicode-instructions`, expanding the deterministic catalog to **252 rules** (188 immediate tier) across 18 rule packs with 100% fixture coverage.

## [0.9.0] - 2026-10-26

### Added
- **Proactive Vulnerability Flaw Detection & Prevention (Round 2)**: Added 3 new deterministic rules anticipating and preventing critical flaw patterns across AI tool execution, persistent worker runtimes, and archive extractions:
  - `ai/tool-call-command-injection`: Proactively detects AI agent tool-call arguments passed directly into system shell executors (`child_process.exec`, `subprocess.run(shell=True)`, `os.system`), stopping prompt injection from escalating to host RCE.
  - `php/worker-state-leak`: Flags per-request user, tenant, and session identity retained in static class properties, preventing cross-request state pollution in persistent runtimes (FrankenPHP worker mode, Laravel Octane, Swoole, RoadRunner).
  - `js/zip-slip-archive-traversal`: Flags unvalidated archive extraction stream pipes and file writes that lack canonical target prefix checks, preventing arbitrary file overwrite via malicious `../` paths.
  - Expanded catalog to **250 deterministic rules** (186 in immediate tier) with 100% fixture coverage across 18 rule packs.
- **Local Preflight Verification & Git Compliance Automation (`npm run preflight`)**:
  - Added `scripts/preflight.mjs`: comprehensive multi-phase preflight runner guaranteeing local parity with GitHub Actions CI and npm registry publishing.
  - Automated Git Pre-Push Hook (`.git/hooks/pre-push` via `scripts/install-hooks.mjs`): automatically intercepts `git push` locally, executing all 732 tests, progress audit, demo golden checks, self-scan, and npm checks before code ever leaves the machine.
  - Integrated with `package.json`: added `"preflight"`, `"preflight:fix"`, `"preflight:npm"`, `"preflight:github"`, `"prepare"`, and automatic preflight invocation in `"prepublishOnly"`.
  - Added test coverage in `tests/build.test.mjs` verifying preflight dry-run and hook installation.

## [0.8.0] - 2026-10-26

### Added
- **Proactive Vulnerability Flaw Detection & Prevention**: Added deterministic rules anticipating and preventing critical memory corruption, amplification, and resource exhaustion vulnerabilities (including Brotli decoder CVE-2026-111497 and PHP2Shell CVE-2026-109618 / CVE-2026-109619):
  - `js/unbounded-decompression`: Detects `zlib` and `brotli` decompression calls (`gunzipSync`, `brotliDecompressSync`, `inflateSync`, `unzipSync`) invoked without `maxOutputLength` caps.
  - `py/unbounded-decompression`: Detects Python `zlib.decompress()` and `brotli.decompress()` without `max_length` bounds.
  - `php/memory-limit-disabled`: Detects `ini_set('memory_limit', '-1')` and `ini_set('memory_limit', '0')`, preventing Zend MM allocator corruption and memory exhaustion DoS.
- **Automated Fixer Expansion**: Added surgical fixer for `php/memory-limit-disabled` in `airtight fix`, replacing unbounded `-1` or `0` limits with safe, bounded allocations (`512M`).
- **Decompression Sink & Raw Request Taint Tracking**: Expanded intra-procedural taint analysis in `engine/src/taint.mjs` with `decompression` sink patterns and `php://input` source tracking, elevating findings when untrusted user input directly reaches decompression routines.
- **Rule Catalog Expansion**: Catalog expanded to 247 rules (183 immediate tier) across 18 rule packs with 100% test fixture coverage.

## [0.7.0] - 2026-10-17

### Added
- **Source-to-Sink Taint & Reachability Analysis Engine (`engine/src/taint.mjs`)**: Intra-procedural taint analysis across JavaScript/TypeScript, Python, Go, Java, PHP, and C#. Tracks untrusted request parameters, headers, and bodies through local assignments and string interpolations to dangerous sinks (SQL, command execution, SSRF, eval, file I/O). Findings with verified taint paths are elevated to confirmed confidence and priority, and annotated with full provenance chains in JSON, SARIF, and MCP exports.
- **PHP / Laravel Security Pack (`php/`)**: Added 4 deterministic rules detecting raw SQL concatenation (`php/sql-concatenation`), PHP object injection via `unserialize()` (`php/unserialize-untrusted`), arbitrary command execution (`php/command-exec`), and unescaped Blade `{!! !!}` output XSS (`php/blade-unescaped-xss`).
- **.NET / C# Security Pack (`dotnet/`)**: Added 4 deterministic rules detecting raw SQL injection in EF Core / ADO.NET (`dotnet/sql-string-concat`), shell command injection via `Process.Start` (`dotnet/command-injection`), insecure object deserialization via `BinaryFormatter` / Json.NET `TypeNameHandling` (`dotnet/insecure-deserialization`), and weak password hashing algorithms (`dotnet/weak-password-hash`).
- **Catalog & Demo Expansion**: Catalog expanded to 244 rules (180 immediate tier) across 18 rule packs. Added PHP and .NET components to `demo/vulnerable-shop`.

## [0.6.0] - 2026-10-11

### Added
- **Automated Remediation Engine (`airtight fix`)**: Added `airtight fix [paths...]` command with automated surgical patch generation for unambiguous, mechanical rules across Docker Compose, CI/CD Actions SHA pinning, git secret hygiene, CloudFormation, Terraform, and insecure client options. Supports `--dry-run` git-compatible unified diff generation.
- **Native Model Context Protocol (MCP) Server (`airtight mcp`)**: Zero-dependency stdio JSON-RPC 2.0 server exposing 7 native security tools (`airtight_detect`, `airtight_map`, `airtight_correlate`, `airtight_fix`, `airtight_findings`, `airtight_controls`, `airtight_sbom`) directly to agent IDE environments (Claude Desktop, Cursor, Windsurf, Cline, Zed).
- **Cross-Layer Ingress & Exposure Correlation (`airtight correlate` / `map --with-exposure`)**: Correlates IaC network exposure (Terraform, CloudFormation, Kubernetes, Compose) with application listening ports across 10 frameworks. Elevates findings reachable from `0.0.0.0/0` to Critical (P0) with attack path visualization.
- **CVSS 3.1 Scoring Engine**: Generates deterministic CVSS 3.1 vector strings and base scores for detected findings and SARIF / MCP exports.
- **Rule Pack Expansion (236 rules)**: Added 36 new deterministic security rules covering GitHub Actions CI/CD workflows (`gh/`), CloudFormation (`cfn/`), Helm (`helm/`), Cloudflare Workers (`cloudflare/`), Nuxt 3, and SvelteKit.
- **Real-World Infrastructure Benchmarks**: Expanded benchmark suite in `scripts/benchmark.mjs` measuring real-world repositories with sub-second latencies.

### Changed
- **CLI Process Stream Flushes**: Hardened `airtight` CLI wrapper and engine exit handlers (`safeExit`) with blocking stream mode and write drain callbacks to prevent stdout pipe truncation in spawned subshells and CI runners.

## [0.5.0] - 2026-10-04

### Added
- **Attack Surface Mapping (`airtight map`)**: Added `airtight map [paths...]` command statically inventorying HTTP route endpoints across 8 frameworks (Express, Fastify, Next.js App Router, Flask, FastAPI, Django, Gin, Spring) and correlating dangerous sinks (SQL, eval, exec, SSRF, file I/O) within route scope.
- **AI & LLM Application Security Pack (`ai/`)**: Added 5 deterministic rules detecting prompt injection in RAG templates, model output passed to `eval`/`exec`/SQL, open MCP servers exposing raw shell commands or root filesystems, and client-side model API key leaks.
- **Docker Compose Security Pack (`compose/`)**: Added 4 rules detecting `privileged: true`, `network_mode: host`, docker socket mounts (`/var/run/docker.sock`), and host root filesystem volume mounts. Total compiled rule count expanded to 200 rules (140 immediate tier).
- **Framework Knowledge Cards & Vulnerability Checklists**: Added 6 on-demand framework cards (`skill/reference/frameworks/*.md`) and 5 deep-dive vulnerability checklists (`skill/reference/classes/*.md`: IDOR/tenancy, SSRF, OAuth/OIDC, financial races, LLM security).
- **New Skill Commands**: Added `airtight triage` (ingesting and verifying external SARIF, Snyk, Dependabot reports) and `airtight attest` (generating machine-verified SOC 2 / ISO 27001 evidence).
- **Infrastructure Benchmarks**: Expanded `scripts/benchmark.mjs` to measure real-world infrastructure repositories (`bridgecrewio/terragoat`, `bridgecrewio/k8sgoat`, and clean reference `terraform-aws-vpc`).
- **Model-Layer Eval Harness & Promptfoo Integration**: Created `eval/promptfoo.yaml` and seeded evaluation cases (`eval/cases/`) with 5 real rule-blind vulnerabilities and 5 safe decoys, runnable via `npm run eval:review` or `npx promptfoo eval`.

### Changed
- **Harness Symlinking & De-duplication**:
  - Eliminated 286 redundant markdown files and over 300,000 lines of duplicated code across tracked agent harnesses.
  - Linked all 18 tracked agent harnesses (`.claude/skills/airtight`, `.cursor/skills/airtight`, `.agent/skills/airtight`, etc.) back to canonical `skill/reference` and `skill/scripts` using relative symlinks.
  - Standardized all 14 reference playbooks in `skill/reference/` to be completely harness-agnostic, referencing `airtight` directly without per-harness placeholders (`{{scripts_path}}`).
  - Added dedicated standalone plugin staging in `plugin/` with fully materialized files for standalone Claude plugin distribution.
  - Added build-time invariant tests in `tests/build.test.mjs` verifying symlink integrity and targets across all 18 agent harnesses.

## [0.4.0] - 2026-09-30

### Added
- **Software Bill of Materials (SBOM)**: Added `airtight sbom [paths...]` command generating valid CycloneDX 1.5 JSON documents with canonical Package URLs (`purl`) covering npm, PyPI, crates.io, and Go dependencies.
- **Deterministic Lockfile Parsing & OSV Advisory Scanning**:
  - Implemented `engine/src/lockfile.mjs` parsing `package-lock.json` (v1/v2/v3), `yarn.lock` (v1/v2), `pnpm-lock.yaml`, `Cargo.lock`, `go.sum`, `requirements.txt`, and `poetry.lock`.
  - Implemented `engine/src/osv.mjs` querying OSV batch API (`querybatch`) with offline local disk caching (`.airtight/cache/osv.json`) and fail-open offline resilience.
  - Automatically correlates dependency advisories into Airtight's finding taxonomy during deep dependency scans (`--pack dep`).
- **Python `pre-commit` Framework Hook**: Added `.pre-commit-hooks.yaml` at repository root, enabling plug-and-play local pre-commit gatekeeping with `airtight detect`.
- **Org Policy Layering & Central Waivers**:
  - `extends`: Inherit and recursively compose base configuration files (`config.json` extends ancestor configs with circular dependency protection).
  - `severityOverrides`: Configure per-rule severity overrides in project configuration.
  - `rulePaths`: Load and compile custom enterprise YAML rule packs from local paths or globs.
  - `waiverPolicy`: Enforce central risk acceptance rules including maximum expiration limits (`maxExpiryDays`) and required approver email domains (`requiredApproverDomain`).

## [0.3.1] - 2026-09-30

### Added
- **SARIF 2.1.0 Output Renderer**: `airtight detect --format sarif` outputs compliant OASIS SARIF 2.1.0 JSON with full rule metadata (CWEs, OWASP tags, descriptions, remediation markdown), precision ratings, and location fingerprints (`partialFingerprints.primaryLocationLineHash`) for seamless integration with GitHub Code Scanning, GitLab SAST, and DefectDojo. All SARIF fields scrub through the engine's secret redaction vault.
- **Reusable Composite GitHub Action (`action.yml`)**: Official composite GitHub Action at repository root (`denaes/airtight@v0.3.1`) for automated CI/CD security scanning. Supports configurable scan paths, baseline suppression (`baseline`), git diff scoping (`since`), SARIF reporting, automatic SARIF upload to GitHub Code Scanning via `github/codeql-action/upload-sarif`, and compliance control verification (`verify-controls`).
- **Unified Output Formatting**: Added `--format <text|json|sarif>` to the CLI engine (`--json` preserved as an alias for `--format json`).
- **Redaction Containment Suite**: Extended `tests/redaction.test.mjs` to verify that planted secrets never escape through in-process SARIF rendering or CLI SARIF export.

## [0.3.0] - 2026-09-30

### Added
- **Multi-Language Expansion**: Added 40 deterministic rules across Go, Java, Rust, Python, and JavaScript, expanding rule corpus from 151 to 191 rules (131 immediate tier, 60 deep tier).
- **Go Pack** (19 rules): SQL injection (`sql-string-concat`), shell command execution (`command-exec-shell`), insecure TLS verification (`tls-insecure-skip-verify`), temporary files in `/tmp` (`tempfile-insecure`), custom entity XXE (`xxe-xml-decoder`), SSRF (`ssrf-from-input`), Zip Slip (`zip-slip`), template escaping bypass (`html-template-unescaped`), cookie flags, Gin debug mode.
- **Java Pack** (18 rules): LDAP injection (`ldap-injection`), path traversal from request parameters (`path-traversal`), SSRF (`ssrf-from-input`), Spring Security CSRF disablement (`spring-csrf-disabled`), CORS wildcard with credentials (`cors-wildcard`), insecure deserialization, XXE parsers, SQL concatenation, command exec, weak hash/cipher.
- **Rust Pack** (8 rules): Insecure temporary file creation in shared system directories (`tempfile-insecure`), command injection (`command-injection`), SQL format string interpolation (`sql-format`), path traversal (`path-traversal`), weak RNG (`weak-rng`), TLS skip verify.
- **Python Pack** (34 rules): JWT decoded without signature verification (`jwt-decode-unverified`), deprecated `ssl.wrap_socket` (`ssl-wrap-socket-deprecated`), Zip Slip (`zipfile-extractall`), ReDoS from request input (`re-compile-from-input`), MongoDB `$where` evaluation (`nosql-injection`), Paramiko `AutoAddPolicy`.
- **JavaScript & TypeScript Pack** (29 rules): JWT decoded without signature verification (`jwt-decode-unverified`), excessive body parser request limits (`express-body-parser-large-limit`), prototype pollution, node-serialize, libxml XXE, CSRF ignore methods.
- **CLI Stale Rule Detection**: `engine/src/cli.mjs` checks file modification timestamps on `engine/rules/*.yaml` and warns developers when source YAMLs are newer than the compiled rule bundle.
- **Rule Breakdown Command**: `airtight rules --count-by-pack [--json]` emits per-pack rule distributions.
- **Baseline Filtering Mode**: `airtight detect --baseline <path>` suppresses known findings from historical `.airtight/findings.ndjson` or JSON scans, reporting only new net-delta findings and enabling immediate CI adoption on legacy repositories.
- **Git Diff Mode**: `airtight detect --since <git-ref>` restricts scanner execution to files modified or added since a git reference, drastically speeding up PR analysis.
- **Automated Pack Table Auditing**: Pre-commit progress audit (`npm run audit:progress`) verifies that the README rule packs table and counts exactly match compiled engine state.
- **CI Supply-Chain Hardening**: GitHub Actions workflows pin third-party actions to immutable commit SHAs with semantic version trailing comments, and check all 18 tracked agent harnesses for output drift.

## [0.2.0] - 2026-09-27

### Added
- Multi-language engine support with initial Go (6 rules), Java (7 rules), and Rust (1 rule) sinks.
- Pre-commit progress audit suite (`scripts/progress-audit.mjs` and `npm run audit:progress:fix`) to enforce zero documentation, rule count, or harness drift.
- Secret redaction vault with masking at finding generation time and plant-and-grep output verification tests (`tests/redaction.test.mjs`).
- Findings store (`.airtight/findings.ndjson`) tracking state transitions (`open` &rarr; `fixed` &rarr; `regressed`) and waiver expirations with named approvers.
- Verified compliance controls register (`airtight controls verify`) projecting findings onto SOC 2, ISO 27001, and CIS benchmarks.
- Multi-harness generator supporting 18 AI coding agent environments (Claude, Cursor, Gemini, Copilot, Trae, etc.).

## [0.1.0] - 2026-09-24

### Added
- Initial release of Airtight: deterministic security rule engine, edit-site hook, and review playbooks.
- Core rule packs for secrets (15 formats), Docker containers (10 rules), Kubernetes manifests (18 rules), CI/CD workflows (8 rules), dependencies (12 rules), Terraform (20 rules), JavaScript sinks, and Python sinks.
- Edit-time hook with rate limiting, session deduplication, and fail-open guarantees.
