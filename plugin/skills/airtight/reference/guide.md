# Guide: Pre-Edit Security Invariants & Context Generator

Query deterministic security invariants, forbidden sinks, and framework-specific secure patterns **before** writing code for a security-sensitive feature so the implementation passes the edit hook on the first attempt.

## 1. When to run

Run `guide` before implementing or refactoring code that touches authentication, database queries, file handling, outbound HTTP fetches, OAuth flows, multi-tenant data access, payments, LLM/tool execution, or infrastructure manifests:

```bash
airtight guide <topic...> [--stack <framework>] [--compact]
```

Examples:
```bash
airtight guide jwt auth --stack express
airtight guide file upload zip
airtight guide sql pagination --compact
airtight guide stripe webhook payment
```

Options:
- `--stack <framework>`: explicitly target a framework (`express`, `nextjs`, `fastapi`, `django`, `flask`, `gin`, `spring`). When omitted, Airtight auto-detects the stack from workspace manifests (`package.json`, `pyproject.toml`, `requirements.txt`, `go.mod`, `pom.xml`).
- `--compact` / `--agent`: single-line `[INVARIANT]`, `[FORBIDDEN]`, and `[SECURE]` directives designed for minimal context token usage.
- `--json`: structured JSON output including `matchedTopics`, `frameworks`, and `enforcedRules`.

## 2. Supported security domains

- `sql`: Parameterized queries, allowlisted dynamic `ORDER BY` identifiers, tenant-scoped `WHERE` predicates.
- `auth`: JWT algorithm pinning, cookie `httpOnly`/`secure`/`sameSite` flags, timing-safe secret comparison, Argon2id/bcrypt hashing.
- `oauth`: OAuth `state` CSRF binding, PKCE, strict `redirect_uri` allowlisting, relative post-login redirects.
- `tenancy`: Server-derived actor identity, composite `(id, org_id)` lookups, mass-assignment prevention.
- `upload`: Canonical `path.resolve` prefix guards, Zip Slip archive traversal prevention, randomized storage keys.
- `ssrf`: URL scheme enforcement, private/metadata IP blocklists (`169.254.169.254`), disabled automatic redirects.
- `shell`: Argument-array execution (`execFile`/`spawn` with `shell: false`), `--` flag injection delimiters.
- `llm`: Untrusted model/RAG output handling, schema-validated tool arguments, prompt poisoning shields.
- `state`: Atomic conditional balance updates (`UPDATE ... WHERE balance >= $1`), raw-body webhook HMAC verification, idempotency keys.
- `crypto`: CSPRNG token generation (`crypto.randomBytes`), AES-256-GCM, strict TLS verification.
- `xss`: Contextual HTML sanitization (`DOMPurify`), safe link schemes, strict CORS origin allowlists.
- `iac`: Non-root containers, dropped capabilities, 40-char pinned GitHub Action SHAs, encrypted cloud storage.

## The way this command fails

**Following the checklist mechanically while missing the application's actual trust boundary.** `airtight guide` gives you the floor invariants for a vulnerability class and framework, but it does not know which fields in this specific repository are privileged or which roles are allowed to cross organization boundaries. Always combine `guide` invariants with the project's declared `THREATS.md` and `CONTROLS.md`, and rank any discovered gaps using [severity.md](severity.md).
