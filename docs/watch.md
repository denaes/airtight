# Watching dependencies for CVEs

`airtight watch` answers three questions in one run, for a repo or for a stack
you name:

1. Which of our dependencies have known vulnerabilities?
2. Which should we update first?
3. What changed since the last run?

It does not schedule itself and it does not notify anyone. It reads, asks the
advisory services, writes a report, and sets an exit code. Cron, CI, an agent or
a person running it by hand decides when, and decides where the report goes.
That is deliberate: the same command works under all of them.

```bash
airtight watch .                                  # markdown report on stdout
airtight watch ../ti-platform ../lens --out report.md
airtight watch --component npm:lodash@4.17.15     # a stack, no repo needed
airtight watch --sbom sbom.json --format json     # a CycloneDX SBOM
```

## What it reads

| Input | How |
|---|---|
| A repo or directory | Walks for lockfiles: `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `Cargo.lock`, `go.sum`, `requirements*.txt`, `poetry.lock` |
| A component | `--component npm:lodash@4.17.15` or a purl (`pkg:npm/%40scope/pkg@1.2.3`), repeatable. Ecosystems: `npm`, `pypi`, `cargo`, `go` |
| An SBOM | `--sbom file.json`, CycloneDX with purls (`airtight sbom`, Syft, Trivy) |

Several paths in one run produce one report with a section per target. The same
advisory found in several lockfiles is one item that lists every location, and
the several identifiers OSV publishes for one issue (GHSA, PYSEC, CVE) are one
advisory with all of them kept as aliases. A lockfile that is found but yields
no packages is listed as unread rather than counted as clean.

### Runtimes, images and managed services

Besides libraries, `watch` reads the repo's own declarations of what it runs on,
and checks each version's **lifecycle** against [endoflife.date](https://endoflife.date):

| Found in | Components |
|---|---|
| Terraform (`*.tf`, with `var.x` resolved from defaults and `.tfvars` in the same directory) | `aws_eks_cluster` and the EKS module (`cluster_version`); `aws_db_instance` and `aws_rds_cluster` for Postgres, MySQL, MariaDB and Aurora (`engine` + `engine_version`); `aws_opensearch_domain` and `aws_elasticsearch_domain`; `aws_lambda_function` runtimes |
| SST and Pulumi TypeScript (`sst.config.ts` and files under `infra*/`, `stacks/`, `deploy/`) | `sst.aws.Aurora`, `Postgres`, `Mysql`, `Redis`, `Valkey`, `OpenSearch`, `Function` (runtime); `aws.rds`, `aws.elasticache`, `aws.opensearch`, `aws.eks` and `aws.lambda` resources; `const X_IMAGE = '...'` constants. Only string literals are read. A database, cache or function with **no version or runtime written down** is listed as "not pinned": whatever SST or AWS defaults to is what runs, and that is exactly the case where the version drifts unnoticed |
| Dockerfiles | every `FROM`, with `ARG` defaults substituted, multi-stage aliases and `scratch` skipped. `apache/airflow` maps to Airflow; AWS Lambda base images (`lambda/nodejs`, `lambda/python`) map to a Lambda runtime |
| Compose, Kubernetes, SAM and CloudFormation YAML | `image:` values (a compose `${VAR:-default}` resolves to its default) and Lambda `Runtime:` |
| Runtime pins | `.nvmrc`, `.node-version`, `.tool-versions`, `mise.toml` `[tools]`, `package.json` `engines.node` (only when it names a version, not a range like `>=18`) |
| Lockfiles | Packages that are a product with a support policy: `apache-airflow`, `django`, `@nestjs/core`, `ember-source`, `react`, `@angular/core`. Only their end-of-life status is reported, not minor-version lag |

Each is reported as one of:

| State | Severity | Meaning |
|---|---|---|
| End of life | high | No more security fixes for that release line |
| Extended support | medium | Past standard support and in paid extended support (EKS, RDS) until a fixed date |
| Ending soon | medium / low | Support ends within 90 / 180 days |
| Behind patch | low | Supported, but newer patches of the same line exist (runtimes, images and services; not libraries) |

AWS Lambda runtimes use the provider's own dates: the **deprecation** date is when
security patches stop (reported as end of life), and updates to functions are
blocked later. The upgrade target stays in the same family (`nodejs18.x` →
`nodejs22.x`, never to Python). A bare major tag such as `redis:7` or `node:22`
floats to the newest minor and is never reported as "behind".

The upgrade target is the oldest release line that is still in standard
support, not the newest. Lifecycle findings are ranked, dated, tracked and
diffed exactly like CVE advisories, in the same action list.

**This is lifecycle data, not CVE data.** OSV has no mapping from "PostgreSQL
13.7" or "EKS 1.28" to CVEs, so these components are never matched to
individual vulnerabilities. "Behind patch" says newer patches exist, not which
CVEs they fix. DynamoDB and Looker have no version in your repo to check.

Anything found but not checkable is listed under "Found but NOT checked":
an unset Terraform variable, an image on a `latest` tag, a templated Helm value,
a product with no end-of-life data. Images whose name is not mapped to an
end-of-life product are listed by name. `--no-components` skips all of this.

Terraform shows what you intend to run, not what is deployed. A cluster upgraded
by hand, or an RDS minor version applied automatically by AWS, will not be
reflected until the files say so.

## What the report contains

- **Verdict.** One line, one of: advisories found, no known advisories,
  INCOMPLETE, or NOTHING WAS CHECKED. The last two are never shown as clean.
- **Action items, ordered.** One per package version, grouped by how soon to
  act: now (48h), this week, this month, backlog. Each names the version to
  upgrade to (the highest fix among that package's advisories, so one upgrade
  closes them all), whether the dependency is direct or transitive, why it
  ranks where it does, and the command to run.
- **What changed since the last run.** New, worsened (severity up, added to
  CISA KEV, a fix became available) and resolved.
- **Coverage.** What was checked against which source and how old the data is;
  which manifests were found but not read; and what this tool does not look at
  at all.
- **Advisory detail.** Every advisory with its CVE alias, EPSS, KEV, fix and
  reference.

Use `--format json` for the same data as a machine-readable document
(`schema: airtight.watch/1`), or `--format text` for a few lines suitable for a
chat message.

## How "update first" is decided

Severity sets the default clock (critical 7 days, high 30, medium 90, low 180).
Signals shorten it:

| Signal | Effect |
|---|---|
| In the CISA KEV catalog | 48 hours, whatever the severity |
| Critical on an internet-facing service | 48 hours |
| High on an internet-facing service | 7 days |
| EPSS at least 50% (critical or high) | 7 days |
| EPSS at least 10% | 7 days (high), 30 days (medium) |
| Dev-only dependency, not in KEV | Not shorter than 30 days |

Due dates run from the day the state file first saw the advisory, so an item
that has sat for a month is overdue rather than perpetually "due next week".

**Exposure is derived from the repo's infrastructure files.** Each target gets
`internet-facing` when its infrastructure shows something public, and the report
lists the file and line as evidence:

| Source | Counts as public |
|---|---|
| SST / Pulumi TypeScript | `public: true` on a load balancer; `StaticSite`, `Nextjs`, `Remix`, `Astro`, `SvelteKit`, `Router`, `ApiGatewayV1/V2`, `Cdn`; a Function with `url`; an `ingress` rule open to `0.0.0.0/0` (outbound `0.0.0.0/0` is ordinary egress and is ignored) |
| Terraform | `aws_lb` / `aws_alb` unless `internal = true` (it defaults to public); `aws_lambda_function_url` with `authorization_type = "NONE"`; `aws_cloudfront_distribution`; API Gateway; security-group ingress open to `0.0.0.0/0` |
| Kubernetes, CloudFormation | `Service` of type `LoadBalancer` / `NodePort`, `Ingress`, open ingress rules (the same static extraction `correlate` uses) |

Docker Compose files and anything under `test`, `e2e`, `example`, `local` or
`dev` paths are ignored: a published port there is a laptop. Precedence is:
`--exposure` (applies to every target, never second-guessed), then
`.airtight/assets.json` (`{ "exposure": "internal" }`, the only way to say
`internal`), then what is derived.

Limits you should know: **no evidence means `unknown`, never `internal`** (a repo
with no load balancer in it may still be served through one defined elsewhere);
**it is per repo**, so one public service makes every package in the repo
`internet-facing`; and it reads intent from files, not what is reachable right
now. A target that becomes internet-facing between runs is reported as
`worsened`. `--exposure unknown` switches derivation off.

**Reachability is import-level presence only.** No call-graph analysis is done.
Each advisory is tagged as `imported-prod` (direct import in non-test source, with
`file:line`), `imported-test-only`, `transitive-only` (not directly imported, but
may still be invoked by a parent dependency), `not-imported` (direct dep with no
static import match), or `unknown` (no source scanned, cap hit, or positive-only
ecosystem mapping for Packagist/Maven/NuGet). Never treat `not-imported` or
`transitive-only` as proof that an advisory is not exploitable. Pass
`--no-reachability` to skip the import scan.

## Scheduling it

Orchestration lives outside. The only state is one JSON file
(`.airtight/watch-state.json` by default, `--state` to move it). It holds
first-seen dates and the last known severity, KEV status and fix for each
advisory, and it is what makes "what changed" possible. Keep it between runs:
commit it, cache it, or store it next to the job. `--no-state` makes every run
stand alone.

New advisories are published against lockfiles that did not change, so run it
on a schedule, not only on commits. Advisory data older than 6 hours (`--max-age`
to change it) is refetched.

**Cron**

```cron
0 6 * * * cd /srv/ti-platform && airtight watch . --fail-on none --out /var/reports/ti-platform-$(date +\%F).md
```

**GitHub Actions** (scheduled, state kept in the Actions cache)

```yaml
on:
  schedule: [{ cron: '0 6 * * *' }]
  workflow_dispatch:

jobs:
  watch:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: '24' }
      - uses: actions/cache@v4
        with:
          path: .airtight/watch-state.json
          key: airtight-watch-${{ github.run_id }}
          restore-keys: airtight-watch-
      - run: npx airtight-security@latest install --providers=claude-code --yes --no-hooks
      - name: Watch
        run: |
          .claude/skills/airtight/scripts/airtight watch . \
            --fail-on new --require-advisories \
            --out watch-report.md | tee -a "$GITHUB_STEP_SUMMARY"
      - uses: actions/upload-artifact@v4
        if: always()
        with: { name: watch-report, path: watch-report.md }
```

**An agent.** Run `airtight watch . --format json` and hand it the document: the
action items are already ranked and carry the commands. An agent can open the
upgrade PRs, or post the markdown report wherever your team reads it.

## Exit codes

| Code | Means |
|---|---|
| `0` | Policy satisfied |
| `1` | The engine failed, bad arguments, or `--require-advisories` and a lookup (OSV or end-of-life) was incomplete or nothing at all was checked |
| `2` | The `--fail-on` policy matched |

`--fail-on` takes `any` (default), `new` (new or worsened since the last run),
`overdue`, `kev`, `critical`, `high`, `medium`, `low` or `none`. For a job that
only produces a report, use `--fail-on none`. For one that pages someone, use
`new` or `kev`.

## Honest limits

- **Not covered at all:** CVEs in container base images, OS packages and
  managed services (lifecycle only, see above); CVEs in Terraform providers,
  modules, and GitHub Actions (pinning & `.terraform.lock.hcl` hygiene only —
  disable with `--no-pins`); binary `bun.lockb`, Elixir `mix.lock`,
  Dart `pubspec.lock`, Swift `Podfile.lock` / `Package.resolved`. Unreadable
  manifests that are present are listed in the report so they are not mistaken
  for clean.
- **Now supported lockfiles:** npm (`package-lock.json`, `yarn.lock`,
  `pnpm-lock.yaml`, `bun.lock`), Python (`requirements*.txt`, `poetry.lock`,
  `uv.lock`, `Pipfile.lock`), Rust (`Cargo.lock`), Go (`go.sum`), PHP
  (`composer.lock`), Ruby (`Gemfile.lock`), Java/Kotlin (`pom.xml`,
  `build.gradle`, `build.gradle.kts`, `gradle.lockfile`), and .NET
  (`packages.lock.json`).
- A `package.json` with no lockfile is flagged: nothing is pinned, so nothing
  can be checked.
- If the advisory service is unreachable the report says INCOMPLETE, lists the
  packages NOT CHECKED, and does not report anything as resolved. Use
  `--require-advisories` to fail the job instead.
- Only CVE identifiers are sent to the EPSS service, and only product names
  (for example `amazon-eks`, `nodejs`) to endoflife.date. OSV receives package
  names and versions, which is how it works.
- Suppressions in `.airtight/config.json` apply, and the report counts them.
