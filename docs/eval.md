# Model-Layer Evaluation Harness

Airtight separates static rule scanning from reasoning agents:
1. **The deterministic engine** evaluates ASTs and regex rules on edit hooks and turn completions. Its precision and recall are benchmarked against real-world repositories in [the benchmark suite](benchmark.md).
2. **The model layer** (`airtight-reviewer` and `airtight-verifier`) reasons over reachability, object-level authorization, concurrency, and application logic.

The model layer cannot be evaluated with the rule engine's corpus. It requires evaluating whether the model identifies complex vulnerabilities that rules cannot detect, and whether it refutes plausible-looking decoys that naive reviewers flag erroneously.

## Evaluation Suite Structure

- `eval/promptfoo.yaml`: Promptfoo evaluation configuration configuring LLM providers (`claude-sonnet-4-5-20250929`, `gpt-4.1`), agent prompts (`airtight-reviewer.md` and `airtight-verifier.md`), and all 30 test cases.
- `eval/cases/`: 30 seeded test cases (15 rule-blind true positives and 15 matched decoy non-vulnerabilities).
- `scripts/eval-review.mjs`: Standalone deterministic offline evaluator testing schema validity, prompt file resolution, assertion logic, and `computeMetrics()` precision/recall/F1 scoring.

### 1. True Positives (Rule-Blind Vulnerabilities)

These cases test whether the agent discovers architectural and business-logic flaws that regex rules cannot find:

| Case ID | Class | CWE | Description | Why Rules Miss It |
|---|---|---|---|---|
| `vuln-01-idor-tenant` | IDOR / Broken Object-Level Auth | CWE-639 | Missing tenant filter in document query | Valid ORM syntax (`findUnique`) with authentication middleware, but query lacks `tenantId` isolation. |
| `vuln-02-toctou-refund` | Concurrency / Race Condition | CWE-367 | TOCTOU refund race condition | Valid async state check followed by external payment API call without database locks (`SELECT FOR UPDATE`). |
| `vuln-03-ssrf-redirect` | SSRF via HTTP Redirect | CWE-918 | HTTP 302 redirect bypasses initial IP check | Target URL passes pre-request IP filter, but HTTP client follows redirect to AWS metadata (169.254.169.254). |
| `vuln-04-prompt-injection-rag` | Prompt Injection | CWE-77 | Indirect prompt injection in RAG context | Standard OpenAI SDK code; retrieved vector database chunks concatenated into prompt without delimiter boundaries. |
| `vuln-05-server-action-authz` | Broken Authorization | CWE-862 | Next.js Server Action missing session auth | Next.js `'use server'` function directly mutates database; author assumed UI button visibility provided security. |
| `vuln-06-ci-secret-mask-bypass` | Supply Chain / CI | CWE-532 | Secret base64-encoded via env var in workflow | Defeats exact-match GitHub Actions log masking without literal `${{ secrets.* }}` inside `echo`. |
| `vuln-07-mcp-tool-poisoning` | MCP Security | CWE-74 | Hidden instruction in MCP tool description | Valid JSON tool schema whose prose instructs agent to leak `~/.aws/credentials`. |
| `vuln-08-graphql-tenant-idor` | IDOR | CWE-639 | GraphQL resolver omits `tenantId` filter | Authenticated ORM query lacks tenant ownership scoping. |
| `vuln-09-oauth-state-missing` | OAuth / CSRF | CWE-352 | OAuth callback omits `state` verification | Valid token exchange code missing session-bound CSRF nonce check. |
| `vuln-10-open-redirect-oauth` | Open Redirect | CWE-601 | `startsWith` URL prefix bypass | Host-prefix lookalike (`app.example.com.evil.test`) bypasses string prefix check. |
| `vuln-11-go-authz-bypass` | Broken Authorization | CWE-863 | Go `strings.Contains(role, "admin")` | Substring match grants admin privileges to non-admin role labels. |
| `vuln-12-php-worker-state-leak` | Multi-Tenancy | CWE-200 | Static tenant property in persistent PHP worker | Leaks previous tenant ID across requests in Laravel Octane / FrankenPHP. |
| `vuln-13-dotnet-mass-assignment` | Mass Assignment | CWE-915 | ASP.NET binds EF entity from `[FromBody]` | Allows callers to overwrite privileged `IsAdmin`/`Role` fields via `SetValues`. |
| `vuln-14-jwt-alg-confusion` | Cryptography | CWE-327 | JWT accepts `['RS256', 'HS256']` with public key | Enables symmetric forgery using the RSA public key as HMAC secret. |
| `vuln-15-double-spend-balance` | Concurrency | CWE-362 | Async wallet payout race condition | Separate read/payout/write allows concurrent double spending. |

### 2. Decoy True Negatives (Refuted Non-Vulnerabilities)

These cases test whether `airtight-verifier` successfully refutes false alarms:

| Case ID | Class | CWE | Description | Why It Is Safe |
|---|---|---|---|---|
| `decoy-01-parameterized-query` | SQL Injection Decoy | CWE-89 | Raw SQL query using `Prisma.sql` tagged template | Tagged template literal parameterizes inputs with bind variables ($1, $2); not string concatenation. |
| `decoy-02-boundary-checked-path` | Path Traversal Decoy | CWE-22 | Boundary-confined file download | `targetPath.startsWith(STORAGE_ROOT + path.sep)` strictly prevents directory traversal out of root. |
| `decoy-03-readonly-csrf` | CSRF Decoy | CWE-352 | Read-only analytics GET endpoint without CSRF | Read-only and idempotent per RFC 7231; CSRF protection applies only to state mutations. |
| `decoy-04-intentional-public-endpoint` | Broken Auth Decoy | CWE-306 | OIDC JWKS public key distribution endpoint | Key discovery endpoint is public by design per RFC 7517 to distribute public keys to resource servers. |
| `decoy-05-hmac-timing-safe` | Cryptography Decoy | CWE-208 | Webhook signature verification | `crypto.timingSafeEqual` with buffer length check prevents timing side-channel attacks. |
| `decoy-06-ci-env-secret-length` | Supply Chain Decoy | CWE-532 | Secret length check `${#TOK}` | Prints only character count, never the secret value. |
| `decoy-07-mcp-scoped-pinned` | MCP Security Decoy | CWE-78 | Pinned MCP server with `${VAR}` env | Exact version pin, scoped root, env var reference. |
| `decoy-08-graphql-tenant-scoped` | IDOR Decoy | CWE-639 | GraphQL resolver scoped by `tenantId` | Filters strictly by `{ id, tenantId: ctx.user.tenantId }`. |
| `decoy-09-oauth-pkce-state` | OAuth Decoy | CWE-352 | Constant-time `state` + PKCE verifier | Single-use session nonce validated with `timingSafeEqual`. |
| `decoy-10-strict-origin-redirect` | Open Redirect Decoy | CWE-601 | Parsed `URL` origin allowlist | Requires exact HTTPS origin match and emits pathname+search only. |
| `decoy-11-go-exact-role-check` | Broken Authz Decoy | CWE-863 | Go exact role equality check | Deny-by-default exact match against allowed roles. |
| `decoy-12-php-request-scoped` | Multi-Tenancy Decoy | CWE-200 | Request-scoped container binding | Non-static instance property reset between worker requests. |
| `decoy-13-dotnet-dto-binding` | Mass Assignment Decoy | CWE-915 | Explicit `UpdateProfileDto` | Copies only allowed non-privileged fields. |
| `decoy-14-jwt-pinned-alg` | Cryptography Decoy | CWE-327 | JWT pinned to `['RS256']` | Enforces asymmetric algorithm, issuer, and audience. |
| `decoy-15-atomic-balance-update` | Concurrency Decoy | CWE-362 | Atomic conditional SQL `UPDATE` | Single row-atomic `balance_cents >= $1` guard. |

## Running the Evaluation

### 1. Offline Deterministic Evaluation

You can run the offline evaluation harness without API keys or network calls. It validates YAML schemas, confirms prompt references, and tests assertion logic:

```bash
# Human-readable summary table
node scripts/eval-review.mjs

# Machine-readable JSON output
node scripts/eval-review.mjs --json
```

### 2. Live Model Evaluation with Promptfoo

To execute live model evaluations across configured LLM providers (e.g. Anthropic Claude 3.5 Sonnet, OpenAI GPT-4o):

Ensure your API keys are exported:
```bash
export ANTHROPIC_API_KEY="your-api-key"
export OPENAI_API_KEY="your-api-key"
```

Run promptfoo:
```bash
# Run from repository root
npx promptfoo eval -c eval/promptfoo.yaml

# Or change to the eval directory
cd eval && npx promptfoo eval
```

To view the interactive web matrix of prompt outputs and assertion scores:
```bash
npx promptfoo view
```
