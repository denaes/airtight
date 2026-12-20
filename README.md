# Airtight

Security guidance for AI coding agents. One skill, deterministic rule packs, and
an edit hook that catches the mechanical failures at the edit site.

> **Status:** v0.17.0, installable from npm across 18 harnesses. Engine with 260
> rules, findings store, control register, 20 commands, edit hook, installer,
> docs, and a demo. Benchmarked against 25 real repositories; see
> [docs/benchmark.md](docs/benchmark.md) and [per-repo reports](docs/benchmarks/README.md) for what that
> covers and what it does not.

**[Documentation](docs/)** · [Getting started](docs/getting-started.md) ·
[Rule reference](docs/rules.md) · [Harnesses](docs/harnesses.md) ·
[Benchmark](docs/benchmark.md) · [MCP server](docs/mcp.md) · [Demo](demo/)

## Why

Every model was trained on tutorial code, Stack Overflow answers, and README
snippets, all of which optimize for *it runs* over *it holds*. That produces a
recognizable set of tells, the security equivalent of purple gradients and Inter
everywhere: `eval()` for dynamic dispatch, string-concatenated SQL,
`verify=False` to make the request work, `0.0.0.0/0` to make the deploy work,
the API key inlined "for now."

Airtight splits the work along the line that actually matters. The deterministic
engine owns the mechanical floor: token formats, dangerous sinks, container and
CI misconfiguration. The model layer owns what only reasoning can reach:
whether a sink is reachable with attacker-controlled input, whether the
authorization logic is correct, and where the trust boundaries really sit.

## Install

```bash
npx airtight-security install
```

Detects the harnesses you have and asks before writing. **18 supported** —
Claude Code, Cursor, Codex, Copilot, Gemini, OpenCode, Grok, Hermes and more,
each getting its own frontmatter, agent format, command prefix and hook
manifest. Confidence per harness is recorded rather than implied; see
[harnesses](docs/harnesses.md).

The package is `airtight-security` (`airtight` was taken on npm); the command
it installs is `airtight`.

Claude Code can also install from the plugin marketplace:

```
/plugin marketplace add denaes/airtight
```

Or vendor any harness by copying its directory out of a clone. Needs Node 20
and nothing else: the engine is one bundled file with no runtime dependencies.

Then, inside your project:

```
/airtight init          # write THREATS.md and CONTROLS.md
/airtight guide <topic> # pre-edit security invariants before writing code
/airtight diff          # scan only uncommitted/staged git diff hunks
/airtight audit         # deterministic sweep, scored
/airtight review <x>    # deep reasoning review
/airtight harden <x>    # the only command that edits
```

## See it work

[`demo/vulnerable-shop`](demo/) is a storefront written the way a model writes
code when nobody has asked it about security. Eleven files:

```
total findings:   55
distinct rules:   51
by priority:      24 P0, 16 P1, 11 P2, 4 P3
by pack:          ci=5 container=7 dep=7 go=1 js=9 k8s=10 py=5 secret=4 terraform=7
```

Nothing in it looks careless. `` db.query(`SELECT ... ${req.query.customer}`) ``
is a template literal used with the right method, and it is SQL injection.
`path.join('/var/invoices', req.params.name)` looks like the careful choice and
resolves `../` happily. Those are not the mistakes of someone who does not know
better; they are what *make it work* produces.

## Measured against real code

Twenty-five real-world repositories nobody wrote for airtight, covering application code,
APIs, AI/MCP servers, and cloud infrastructure. Run locally with
`node scripts/benchmark.mjs --write-reports` — [full method and results](docs/benchmark.md) · [per-repo reports](docs/benchmarks/README.md).

| Repository | Suite | Kind | Files | Findings | P0 |
|---|---|---|---:|---:|---:|
| OWASP/NodeGoat | app | vulnerable | 93 | 15 | 3 |
| juice-shop/juice-shop | app | vulnerable | 1,204 | 123 | 11 |
| OWASP/crAPI | app | vulnerable | 521 | 269 | 19 |
| adeyosemanputra/pygoat | app | vulnerable | 451 | 173 | 33 |
| WebGoat/WebGoat | app | vulnerable | 1,576 | 84 | 15 |
| digininja/DVWA | app | vulnerable | 240 | 33 | 9 |
| harishsg993010/damn-vulnerable-MCP-server | ai | vulnerable | 112 | 36 | 2 |
| beejak/Vulnerable-MCP-Server | ai | vulnerable | 73 | 24 | 4 |
| bridgecrewio/terragoat | infra | vulnerable | 69 | 34 | 7 |
| bridgecrewio/k8sgoat | infra | vulnerable | 154 | 149 | 12 |
| fastify/fastify | app | clean | 399 | 1 | **0** |
| expressjs/express | app | clean | 216 | 0 | **0** |
| nestjs/typescript-starter | app | clean | 62 | 0 | **0** |
| nuxt/starter | app | clean | 35 | 0 | **0** |
| laravel/laravel | app | clean | 66 | 0 | **0** |
| gin-gonic/gin | app | clean | 130 | 11 | **0** |
| psf/requests | app | clean | 122 | 9 | **0** |
| spring-projects/spring-petclinic | app | clean | 123 | 21 | **0** |
| jasontaylordev/CleanArchitecture | app | clean | 251 | 3 | **0** |
| terraform-aws-modules/terraform-aws-vpc | infra | clean | 111 | 16 | **0** |
| helm/examples | infra | clean | 15 | 7 | **0** |
| pallets/flask | app | clean | 231 | 7 | 1 |
| fastapi/full-stack-fastapi-template | app | clean | 240 | 60 | 1 |
| tokio-rs/axum | app | clean | 510 | 33 | 6 |

**Zero false-positive P0s in production application code.** Across 14 clean repositories
(168 findings, 8 at P0), every P0 is a genuine rule hit: committed example keys
(`tokio-rs/axum` `examples/**/self_signed_certs/key.pem`, zero Rust findings), a Traefik
Docker socket mount (`fastapi/full-stack-fastapi-template`), or Flask's default `DEBUG = True`
template. `js/prototype-pollution` tuning dropped `fastify/fastify` from **17 → 1** and
`expressjs/express` from **5 → 0**. One additional sample collection
(`aws-samples/serverless-patterns`, 12,405 files) is tracked separately as informational.
[Full benchmark breakdown](docs/benchmark.md) · [Per-repo reports](docs/benchmarks/README.md).

## Commands

`skill/` is the source of truth. 20 commands in three categories:

| Command | Category | Does |
|---|---|---|
| `init` | Establish | Write `THREATS.md` and `CONTROLS.md` plus the control register |
| `threat-model` | Establish | STRIDE per trust boundary, before the code exists |
| `guide` | Establish | Pre-edit security invariants, forbidden sinks, and secure framework patterns |
| `review` | Evaluate | Deep reasoning review, dual-subagent, adversarially verified |
| `audit` | Evaluate | Deterministic sweep, scored per domain |
| `diff` | Evaluate | Scan only uncommitted or staged git diff hunks with surgical fix previews |
| `secrets` | Evaluate | Working tree and git history, redacted, with a rotation plan |
| `deps` | Evaluate | Advisories with honest reachability reporting |
| `supply-chain` | Evaluate | CI triggers, token scope, action pinning, provenance |
| `infra` | Evaluate | Terraform, Kubernetes, containers |
| `correlate` | Evaluate | Cross-layer IaC exposure & application sink graph |
| `guard` | Evaluate | Active agent execution guardrail & tool firewall |
| `shield` | Evaluate | Agent memory & context poisoning shield against indirect injection |
| `dashboard` | Evaluate | Interactive posture telemetry, attack surface graph, and guardrails |
| `triage` | Evaluate | Reconcile external scanner reports (SARIF, Snyk, Dependabot) |
| `attest` | Evaluate | Machine-verified control evidence for SOC 2 / ISO 27001 |
| `fix` | Fix | Surgically patch mechanical security findings with diff preview |
| `harden` | Fix | Interactive triage and remediation for complex findings |

Both subagents are read-only by construction, and there is a test that fails if
either gains `Write`. They exist to read hostile content and report on it; an
agent that can do both is the shape the prompt-injection invariant exists to
prevent.

## Rule packs

| Pack | Rules | Tier | Covers |
|---|---:|---|---|
| `secret` | 15 | text, js | Provider token formats, private keys, tracked `.env`, entropy |
| `container` | 11 | dockerfile | Root user, mutable tags, baked credentials, pipe-to-shell |
| `ci` | 12 | yaml | `pull_request_target`, script injection, unpinned actions, token scope |
| `dep` | 13 | text | Install scripts, wildcard versions, plaintext registries, unpinned git refs |
| `terraform` | 29 | hcl | Open ingress, wildcard IAM, public storage, unencrypted state |
| `k8s` | 22 | yaml | Privileged pods, host namespaces, wildcard RBAC, runtime socket mounts |
| `js` | 38 | text | Injection sinks, TLS/CORS misconfiguration, prototype pollution, JWT verification, body limits |
| `py` | 35 | text | Deserialization, `shell=True`, SQL injection, SSRF, JWT verification, deprecated SSL |
| `go` | 19 | text | SQL injection, shell exec, TLS verification, temporary files, XXE, SSRF |
| `java` | 18 | text | Command execution, SQL concat, XXE parsers, path traversal, LDAP, SSRF |
| `rust` | 8 | text | Command injection, SQL formatting, insecure temporary files, weak RNG |
| `ai` | 11 | text | LLM output to execution, unparameterized SQL, RAG interpolation, dangerous MCP tools, indirect prompt injection, hidden unicode |
| `compose` | 5 | yaml | Privileged mode, host network mode, docker socket mounts, root filesystem mounts |
| `cloudflare` | 4 | text | Plaintext secrets in wrangler, worker SSRF, D1 SQL concatenation, CORS wildcard |
| `cfn` | 6 | yaml | Public S3 buckets, open security group ingress, wildcard IAM, unencrypted EBS, public RDS, disabled CloudTrail |
| `helm` | 4 | yaml | Privileged containers, host network namespace, missing resource limits, cluster-admin bindings |
| `php` | 6 | text | SQL concatenation, object injection via unserialize, shell execution, unescaped Blade XSS |
| `dotnet` | 4 | text | EF Core SQL concatenation, Process.Start command injection, BinaryFormatter deserialization, weak password hashing |

## The edit hook

```bash
node engine/src/cli.mjs hooks on        # install for this project
node engine/src/cli.mjs hooks status
```

Two tiers. After each edit the immediate tier runs: the rules that are
mechanical, unambiguous, and cheap to correct right there. On stop, every rule
runs over the files touched that session. A `critical` finding at `confirmed`
confidence blocks the write; everything else advises; a detector failure always
fails open, and so does a missing Node runtime.

Restraint is most of the design. The hook deduplicates within a session, stands
down entirely after six edits to one file, and caps output at five findings and
8000 characters. A hook that interrupts too often gets switched off, and a hook
that is switched off protects nobody.

Two messages it is careful about. A file whose findings were already reported
says *"still has 1 finding reported earlier"*, never *"no findings"* — turning a
deduplication into a false all-clear is worse than staying silent. And a genuinely
clean scan says so while underselling itself: the rules cover known shapes, not
reachability, authorization logic, or business rules.

## Findings persist

A scan answers "what is wrong right now". The store answers the questions that
actually run a security program.

```bash
node engine/src/cli.mjs findings sync .        # scan and reconcile
node engine/src/cli.mjs findings list
node engine/src/cli.mjs findings overdue       # past the severity SLA
node engine/src/cli.mjs findings accept <id> --reason "..." --approver "..." --expires 2026-06-01
```

Findings are identified by rule, file, and a fingerprint of the matched value
rather than by line number, so reformatting does not read as a new
vulnerability and one credential in three files is one key to rotate. A finding
that disappears becomes `fixed` rather than being deleted, which is what makes
the next case detectable: a fixed finding that comes back is `regressed`, not
merely open again. Acceptance requires a named approver and a reason, and when
it carries an expiry the finding returns on its own.

The store is sorted newline-delimited JSON, so two branches that each add a
finding edit different lines and git merges them without a conflict.

## Controls are verified, not asserted

`CONTROLS.md` is prose; `.airtight/controls.json` is its machine form. Each
control names the rules that verify it and its mapping into each framework.

```bash
node engine/src/cli.mjs controls verify
node engine/src/cli.mjs controls coverage --framework soc2
```

Two distinctions the report keeps that a naive pass/fail would lose:

- **`unverifiable` is not `holding`.** A control with no rule verifier is
  reported separately, because "nothing checked this" and "this was checked and
  passed" are the two claims an auditor most needs told apart.
- **A verifier naming a rule that does not exist is `broken`.** It would
  otherwise match nothing, produce no findings, and read as evidence.

A framework reference is satisfied only when every control mapped to it is both
declared enforced *and* verified holding. Zero findings against a control nobody
has implemented yet is not evidence of anything.

## Secrets are handled differently

Impeccable's design hook deliberately skips `.env`, `*.pem`, and `secrets.*`.
Airtight has to read exactly those files, so redaction is enforced inside the
engine rather than at the renderer: a `Finding` never holds the credential, and
a scan-wide vault scrubs every byte of output as a second layer. A build-gating
test plants known secrets and greps every output path for them.

Findings keep a short non-reversible fingerprint of the value, so the same
credential in three files is three edits to make but one key to rotate.

## Dependency watch (`airtight watch`)

`airtight watch` checks a repository (or a declared stack) for known CVEs
(via OSV, EPSS, and CISA KEV) and runtime/service end-of-life status (via
endoflife.date), then ranks what to update first and tracks what changed since
the last run in `.airtight/watch-state.json`. See [docs/watch.md](docs/watch.md)
for the full reference.

```bash
airtight watch .                                  # markdown report on stdout
airtight watch . --format text                    # short summary for terminal or chat
airtight watch . --format json                    # machine-readable (airtight.watch/1)
airtight watch ../api ../web --out report.md      # multiple paths, write to file
airtight watch --component npm:lodash@4.17.15     # check a component without a repo
airtight watch --sbom sbom.json                   # check a CycloneDX SBOM
airtight watch . --fail-on new                    # exit 2 only on new or worsened items
```

`--fail-on` accepts `none`, `any` (default), `new`, `overdue`, `kev`, `critical`,
`high`, `medium`, or `low`. Use `--offline` to answer from the local advisory
cache, or `--no-state` for a one-off run without reading or writing state.

### Adding `airtight` to your shell (zsh, bash, fish)

Install globally so `airtight` is directly on your `PATH`:

```bash
npm install -g airtight-security
```

If you prefer not to install globally (or want to run from a local clone), add an
alias to your shell config:

**zsh** (`~/.zshrc`):

```zsh
# Via npx
alias airtight="npx --yes airtight-security"

# Or from a local clone
# alias airtight="node /path/to/airtight/cli/bin/airtight.js"

# Optional shortcut for watching the current repo
alias aw="airtight watch ."
```

Then reload with `source ~/.zshrc`.

**bash** (`~/.bashrc` or `~/.bash_profile`):

```bash
alias airtight="npx --yes airtight-security"
alias aw="airtight watch ."
```

Then reload with `source ~/.bashrc`.

**fish** (`~/.config/fish/config.fish`):

```fish
alias airtight "npx --yes airtight-security"
alias aw "airtight watch ."
```

If `npm install -g` succeeds but `airtight` is not found, add npm's global bin
directory to your `PATH` (for example in `~/.zshrc`):

```zsh
export PATH="$(npm prefix -g)/bin:$PATH"
```

## GitHub Actions & CI

Scan pull requests and push findings to GitHub Code Scanning via the composite action:

```yaml
- uses: denaes/airtight@v0.17.0
  with:
    paths: '.'
    format: 'sarif'
    upload-sarif: 'true'
```

## Development

`skill/` and `engine/` are the authoring surfaces. `.claude/`, `plugin/`, and
`skill/scripts/engine/` are generated and committed — see `AGENTS.md`.

```bash
npm install
npm run build
npm test
npm run preflight                               # verify full GitHub CI and npm compliance
npm run preflight:fix                           # auto-sync harnesses, docs, and goldens

node engine/src/cli.mjs detect .                # exit 0 clean, 2 findings
node engine/src/cli.mjs detect --compact .      # token-optimized 1-line-per-finding agent output
node engine/src/cli.mjs diff --compact          # scan only uncommitted git diff hunks
node engine/src/cli.mjs guide jwt auth          # pre-edit security invariants for a task
node engine/src/cli.mjs detect --format sarif . # SARIF 2.1.0 for Code Scanning
node engine/src/cli.mjs detect --json .         # machine-readable JSON
node engine/src/cli.mjs rules                   # the loaded taxonomy
```

Rules are data, authored as YAML in `engine/rules/` and compiled to JSON at
build time. The runner ships as one file with no runtime dependencies.

Every rule carries a severity, an independent **confidence**, a CWE, and both a
true-positive and a false-positive fixture corpus. A rule missing either half
does not merge — the false-positive corpus is what earns a finding the right to
interrupt someone's edit.

## Why JavaScript?

Airtight is written in pure ECMAScript (ESM) with zero runtime dependencies.
That is an operational choice, not an aesthetic one:

1. **Sub-millisecond edit hooks.** Airtight's primary interface is an in-editor
   AI agent hook (Claude Code, Cursor, Windsurf) invoked on every tool call and
   file edit. Cold-starting native Node.js ESM takes under 15ms. Running through
   a TypeScript runtime loader (`tsx`, `ts-node`) adds 100–300ms of latency per
   edit event, turning an invisible guardrail into an annoying bottleneck.
2. **Fail-open and zero dependencies.** Per `AGENTS.md`, the hook fails open:
   a broken toolchain must never stop a developer from working. The engine ships
   with zero runtime dependencies (`dependencies: {}`) and runs anywhere Node
   $\ge 20$ exists, without transpile steps, tsconfig drift, or source-map
   misalignment during crashes.
3. **Instant verification.** With Node's native test runner (`node:test`), the
   entire test suite (730+ tests covering rules, lockfile parsers, OSV caching,
   and secret redaction) runs in under two seconds with zero build step.
4. **Data-driven invariants over compiler types.** Security rules are declared
   as data (`engine/rules/*.yaml`), validated at build time against eight classes
   of malformed rules, and proved against dual true-positive and false-positive
   fixture corpora.

Type checking is enforced where it helps (JSDoc annotations and schema validation)
without imposing a compiler tax on agent execution.

## Credits

Built on the patterns of [Impeccable](https://github.com/pbakaus/impeccable) by
Paul Bakaus, Apache-2.0. See [NOTICE.md](NOTICE.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
