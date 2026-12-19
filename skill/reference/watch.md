Monitor known dependency CVEs and runtime/infrastructure end-of-life status, producing a ranked, de-duplicated action list with delta tracking and explicit coverage.

## Run

1. Default markdown report (persists delta state to `.airtight/watch-state.json`):
   ```bash
   airtight watch .
   ```
2. Machine-readable JSON for agents or upgrade PR automation:
   ```bash
   airtight watch . --format json
   ```
3. CI gate failing only on new/worsened findings and requiring complete lookups:
   ```bash
   airtight watch . --fail-on new --require-advisories
   ```
4. Declared stack or SBOM without checking out source:
   ```bash
   airtight watch --component npm:lodash@4.17.15 --sbom sbom.json
   ```

Useful flags:
- `--exposure <internet-facing|internal|unknown>`: override exposure derived from infrastructure files.
- `--offline`: use cached advisory and end-of-life data only.
- `--no-components`: skip runtime, container image, and Terraform end-of-life checks.
- `--no-reachability`: skip static import-level reachability tagging.
- `--no-state` / `--state <file>`: disable or move the delta state file.
- `--fail-on <none|any|new|overdue|kev|critical|high|medium|low>`: set exit-2 policy.

Supported lockfiles cover npm (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`), Python (`requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`), Rust (`Cargo.lock`), Go (`go.sum`), PHP (`composer.lock`), Ruby (`Gemfile.lock`), Java/Kotlin (`pom.xml`, `build.gradle`, `build.gradle.kts`, `gradle.lockfile`), and .NET (`packages.lock.json`).

## Interpret reachability honestly

`watch` performs **import-level presence checks only** — never call-graph analysis:
- `imported-prod`: a direct import/require was matched in a non-test source file.
- `imported-test-only`: imports were matched only in test files.
- `transitive-only`: no direct import found and the package is not a direct dependency; it may still be invoked by a parent package.
- `not-imported`: direct dependency with no static import matched (may be a CLI tool, plugin, dynamic import, or alias).
- `unknown`: no source tree scanned, cap hit, or ecosystem where static import names are positive-only (`Packagist`, `Maven`, `NuGet`).

Never downgrade or suppress an advisory solely because import-level reachability is `transitive-only` or `not-imported`. Treat it as triage context, not proof of safety.

## Coverage first

Always report the coverage header before the findings:
- If the verdict says `INCOMPLETE`, list the packages that were not checked and do not report resolved advisories.
- If `uncovered` lists unsupported or unreadable manifests (for example `bun.lockb`, `mix.lock`, or a `package.json` with no lockfile), surface them verbatim.
- For lifecycle items (EKS, RDS/Aurora, OpenSearch, Lambda, Node.js, container images), state clearly that they are support-status checks, not CVE matches.

## The way this command fails

**Treating an incomplete or unchecked watch run as clean.** A short list when OSV timed out, when a repo has only an unsupported manifest, or when no state file persisted between runs looks identical to "nothing is wrong" if you skip the coverage and delta sections. Lead with coverage, keep `--require-advisories` enabled in scheduled CI, and treat `not-imported` as a hint rather than proof that a package is unreachable.
