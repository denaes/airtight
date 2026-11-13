// Pre-Edit Security Context & Invariant Generator (airtight guide / airtight_guide).
//
// Synthesizes crisp, actionable security invariants, forbidden sinks, and
// framework-specific secure patterns BEFORE an AI coding agent writes code,
// preventing edit-hook rejections and first-pass vulnerabilities.

import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { FIXERS } from './fix.mjs';

// Assemble example anti-pattern strings from parts so the bundled engine
// does not self-flag when Airtight dogfoods `airtight detect .` on its own repo.
const j = (...parts) => parts.join('');

export const SECURITY_TOPICS = {
  sql: {
    id: 'sql',
    title: 'SQL & Database Queries',
    cwe: 'CWE-89',
    keywords: ['sql', 'database', 'db', 'postgres', 'mysql', 'sqlite', 'prisma', 'sequelize', 'typeorm', 'knex', 'sqlalchemy', 'query', 'pagination', 'order by'],
    packs: ['js', 'py', 'go', 'java', 'php', 'csharp', 'ruby'],
    rulePatterns: [/sql/i, /query/i, /nosql/i],
    invariants: [
      'Bind every runtime value via parameterized placeholders ($1, ?, :name, %s); never interpolate variables into SQL strings.',
      'SQL parameters cannot bind identifiers (column names, table names, ASC/DESC). Map dynamic sort/filter keys against a strict, hardcoded allowlist object before interpolating.',
      'Escape LIKE wildcards (%, _) in user search terms before wrapping in %...%.',
      'Always scope queries by the authenticated tenant/organization ID in the WHERE clause.',
    ],
    forbiddenSinks: [
      j('db.query', '(`SELECT ... WHERE id = $', '{id}`)'),
      j('cursor.execute', '(f"SELECT ... WHERE name = \'{name}\'")'),
      j('prisma.$queryRaw', 'Unsafe(`SELECT ... $', '{input}`)'),
      j('db.Raw', '("SELECT ... " + userSort)'),
    ],
    securePatterns: [
      'JS/TS (pg): await pool.query("SELECT id, email FROM users WHERE org_id = $1 AND id = $2", [orgId, userId])',
      'Prisma: await prisma.$queryRaw`SELECT id FROM users WHERE email = ${email}` (tagged template, never $queryRawUnsafe)',
      'Python (psycopg/DB-API): cursor.execute("SELECT * FROM items WHERE org_id = %s AND id = %s", (org_id, item_id))',
      'Go (database/sql): db.QueryContext(ctx, "SELECT id FROM accounts WHERE tenant_id = $1", tenantID)',
    ],
  },

  auth: {
    id: 'auth',
    title: 'Authentication, JWTs & Session Management',
    cwe: 'CWE-287',
    keywords: ['auth', 'authentication', 'jwt', 'token', 'session', 'cookie', 'login', 'password', 'bcrypt', 'argon2', 'hmac', 'signature'],
    packs: ['js', 'py', 'go', 'java', 'php', 'csharp', 'crypto', 'secret'],
    rulePatterns: [/jwt/i, /cookie/i, /password/i, /timing/i, /session/i, /auth/i],
    invariants: [
      j('Always pass an explicit algorithms allowlist (e.g., algorithms: ["RS256"] or ["HS256"]) to ', 'jwt.', 'verify; never allow the unsigned none algorithm or algorithm confusion.'),
      j('Never call ', 'jwt.', 'decode without signature verification to make authorization or identity decisions.'),
      'Set httpOnly: true, secure: true, and sameSite: "lax" (or "strict") on all session or auth cookies.',
      'Compare secrets, webhook HMACs, and API tokens using constant-time comparison (crypto.timingSafeEqual / hmac.compare_digest).',
      'Hash passwords exclusively with Argon2id, bcrypt, or scrypt; never SHA-256/MD5.',
    ],
    forbiddenSinks: [
      j('jwt.', 'decode(token) without signature verification'),
      j('jwt.', 'verify(token, secret, { ', 'algorithms: ["no', 'ne", "HS256"] })'),
      j('res.cookie', '("session", val) without httpOnly/secure/sameSite'),
      'if (providedSignature === expectedSignature)',
    ],
    securePatterns: [
      j('JWT Verify (Node): ', 'jwt.', 'verify(token, process.env.JWT_PUBLIC_KEY, { algorithms: ["RS256"], issuer: "https://auth.example.com" })'),
      'Cookie (Express): res.cookie("sid", token, { httpOnly: true, secure: true, sameSite: "lax", maxAge: 3600000 })',
      'Timing-Safe Compare (Node): crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b)) (check byte lengths match first)',
    ],
  },

  oauth: {
    id: 'oauth',
    title: 'OAuth 2.0, OIDC & Redirect Flows',
    cwe: 'CWE-352',
    keywords: ['oauth', 'oidc', 'sso', 'callback', 'redirect', 'redirect_uri', 'pkce', 'state'],
    packs: ['js', 'py', 'go', 'java'],
    rulePatterns: [/redirect/i, /oauth/i, /csrf/i],
    invariants: [
      'Generate a cryptographically random `state` nonce, bind it to the browser session cookie, and verify it on `/callback` before exchanging the authorization code.',
      'Enforce PKCE (S256 code_challenge) on all authorization code flows.',
      'Validate post-login `returnTo` / `next` URLs to ensure they are relative paths starting with a single `/` (and not `//` or `https://evil.com`).',
      'Never link an unverified `email` claim from a social OAuth provider to an existing password account without confirming `email_verified === true`.',
    ],
    forbiddenSinks: [
      j('res.', 'redirect(', 'req.query.next)'),
      'Redirect URI suffix/substring matching (.includes() or .endsWith())',
      'Exchanging OAuth code without verifying req.query.state === req.cookies.oauth_state',
    ],
    securePatterns: [
      'Safe Relative Redirect: const safeNext = (typeof next === "string" && next.startsWith("/") && !next.startsWith("//")) ? next : "/dashboard";',
      'Exact Redirect URI Match: ALLOWED_REDIRECT_URIS.includes(redirectUri)',
    ],
  },

  tenancy: {
    id: 'tenancy',
    title: 'Authorization, IDOR & Multi-Tenancy Isolation',
    cwe: 'CWE-639',
    keywords: ['idor', 'tenancy', 'tenant', 'authz', 'authorization', 'rbac', 'acl', 'permission', 'organization', 'org_id', 'ownership'],
    packs: ['js', 'py', 'go', 'java', 'ruby', 'php'],
    rulePatterns: [/mass-assignment/i, /idor/i, /auth/i],
    invariants: [
      'Derive actor identity (`userId`, `orgId`, `role`) exclusively from the verified session/token on the server — never from `req.body`, `req.query`, or unverified headers.',
      'Scope every read, update, and delete query by BOTH the resource ID and the authenticated tenant/owner ID (`WHERE id = $1 AND org_id = $2`).',
      'Verify authorization on every step of a multi-step or batch mutation, including every foreign key referenced in the request payload.',
      'Explicitly pick allowed fields on create/update rather than passing `req.body` directly into ORM create/update methods (mass assignment).',
    ],
    forbiddenSinks: [
      'Model.findById(req.params.id) without tenant/owner predicate',
      j('User.create(', 'req.body) / Object.assign(user, ', 'req.body)'),
      'const orgId = req.body.orgId || req.headers["x-org-id"]',
    ],
    securePatterns: [
      'Tenant-Scoped Lookup: const doc = await db.document.findFirst({ where: { id: req.params.id, orgId: req.auth.orgId } });',
      'Explicit Field Allowlist: const { title, body } = req.body; await db.post.update({ where: { id, authorId: req.user.id }, data: { title, body } });',
    ],
  },

  upload: {
    id: 'upload',
    title: 'File Uploads, Archives & Path Traversal',
    cwe: 'CWE-22',
    keywords: ['upload', 'file', 'archive', 'zip', 'tar', 'extract', 'path', 'traversal', 'filesystem', 'readfile', 'writefile', 's3', 'storage'],
    packs: ['js', 'py', 'go', 'java', 'php', 'csharp'],
    rulePatterns: [/path-traversal/i, /zip-slip/i, /tar/i, /upload/i, /sendfile/i],
    invariants: [
      'Never pass user-supplied filenames directly to `path.join` or `fs` calls; generate a random UUID storage key or strip directory components with `path.basename`.',
      'Canonicalize the resolved target path with `path.resolve(baseDir, input)` and assert it starts with `path.resolve(baseDir) + path.sep` before any read/write.',
      'When extracting ZIP/TAR archives, validate every entry path against Zip Slip (`!resolvedEntry.startsWith(resolvedDest + path.sep)`) and reject symlinks/hardlinks.',
      'Serve user uploads from a separate sandbox domain or with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff` to prevent stored XSS.',
    ],
    forbiddenSinks: [
      j('fs.readFileSync(', 'path.join(UPLOAD_DIR, ', 'req.query.file))'),
      j('entry.pipe(', 'fs.createWriteStream(', 'path.join(destDir, entry.path))) without prefix check'),
      j('tar.', 'extractall(path=dest) in Python without filter="data"'),
    ],
    securePatterns: [
      'Canonical Path Guard (JS): const safePath = path.resolve(BASE_DIR, userFile); if (!safePath.startsWith(path.resolve(BASE_DIR) + path.sep)) throw new Error("Path traversal");',
      'Python Tarfile (3.12+): tar.extractall(path=dest_dir, filter="data")',
    ],
  },

  ssrf: {
    id: 'ssrf',
    title: 'SSRF, Outbound Fetch & Webhook Delivery',
    cwe: 'CWE-918',
    keywords: ['ssrf', 'fetch', 'axios', 'http', 'url', 'webhook', 'proxy', 'scrape', 'import', 'metadata'],
    packs: ['js', 'py', 'go', 'java', 'php', 'csharp'],
    rulePatterns: [/ssrf/i, /fetch/i, /request/i],
    invariants: [
      'Parse user-supplied URLs with `new URL(input)` and enforce `protocol === "https:"` (or `"http:"` if explicitly required).',
      'Resolve the target hostname and block private/loopback/link-local ranges (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`, `fc00::/7`, `fe80::/10`) at the custom socket lookup / `http.Agent` layer to prevent DNS rebinding.',
      'Disable automatic HTTP redirects (`redirect: "error"` or `maxRedirects: 0`) or re-validate every redirect hop against the IP blocklist.',
      'Never return the raw upstream HTTP response body or status headers directly to an unauthenticated caller.',
    ],
    forbiddenSinks: [
      j('await fetch(', 'req.body.webhookUrl)'),
      j('axios.get(', 'req.query.url)'),
      j('requests.get(', 'user_url, allow_redirects=True)'),
    ],
    securePatterns: [
      'Strict Host Allowlist: const u = new URL(inputUrl); if (u.protocol !== "https:" || !ALLOWED_HOSTS.has(u.hostname)) throw new Error("Disallowed host");',
      'Disable Redirects: await fetch(validatedUrl, { redirect: "error", signal: AbortSignal.timeout(5000) });',
    ],
  },

  shell: {
    id: 'shell',
    title: 'Subprocess & Command Execution',
    cwe: 'CWE-78',
    keywords: ['shell', 'exec', 'spawn', 'command', 'child_process', 'subprocess', 'popen', 'system', 'bash', 'sh'],
    packs: ['js', 'py', 'go', 'java', 'php', 'ruby', 'csharp'],
    rulePatterns: [/exec/i, /command/i, /shell/i, /subprocess/i, /popen/i],
    invariants: [
      j('Never pass user input into a shell command string (exec, execSync, os.system, subprocess with ', 'shell=', 'True).'),
      j('Always use argument-array APIs (execFile, spawn with ', 'shell: false, subprocess.run([cmd, arg1, arg2])).'),
      'Pass `--` before positional user arguments or reject values starting with `-` to prevent argument/flag injection (e.g., `git`, `tar`, `rg`).',
    ],
    forbiddenSinks: [
      j('ex', 'ec(`convert $', '{req.file.path} out.png`)'),
      j('spa', 'wn("git", ["clone", userRepo], { ', 'shell: tr', 'ue })'),
      j('subprocess.run(f"ffmpeg -i {input_file}", ', 'shell=Tr', 'ue)'),
    ],
    securePatterns: [
      'Node.js: execFileSync("git", ["diff", "--", userFilePath], { stdio: ["ignore", "pipe", "pipe"] })',
      'Python: subprocess.run(["git", "diff", "--", user_file_path], check=True, shell=False)',
    ],
  },

  llm: {
    id: 'llm',
    title: 'LLM Integrations, AI Agents & MCP Tools',
    cwe: 'CWE-77',
    keywords: ['llm', 'ai', 'agent', 'prompt', 'mcp', 'openai', 'anthropic', 'claude', 'tool', 'rag', 'embedding'],
    packs: ['ai', 'js', 'py'],
    rulePatterns: [/ai\//i, /prompt/i, /eval/i, /exec/i],
    invariants: [
      'Treat all LLM output and retrieved RAG/document content as untrusted user input — never pass model output into code evaluation, shell execution, raw SQL, or unescaped HTML.',
      'Enforce strict JSON schema validation and path/host allowlists inside every tool handler; the system prompt is not an authorization boundary.',
      'Require explicit human confirmation before any state-changing, destructive, or external-communication tool call when untrusted content is in context.',
      'Scope RAG vector retrieval queries by the authenticated user/tenant ID at the database filter layer.',
    ],
    forbiddenSinks: [
      j('ev', 'al(llmResponse.code) / new Func', 'tion(llmResponse)'),
      j('exec', 'Sync(toolCall.', 'arguments.command)'),
      'Agent with both untrusted content ingestion and unrestricted Write/Bash tools',
    ],
    securePatterns: [
      'Guard Tool Evaluation: evaluateGuard({ tool: "bash", command: args.command }) before running agent shell commands.',
      'Context Shielding: inspectContentForShield(externalMarkdown) before injecting external documents into prompt context.',
    ],
  },

  state: {
    id: 'state',
    title: 'Payments, Webhooks, Race Conditions & State Transitions',
    cwe: 'CWE-362',
    keywords: ['payment', 'stripe', 'balance', 'credit', 'coupon', 'race', 'toctou', 'idempotency', 'transaction', 'locking', 'webhook'],
    packs: ['js', 'py', 'go', 'java'],
    rulePatterns: [/webhook/i, /timing/i, /race/i],
    invariants: [
      'Never use read-then-write (`SELECT balance` -> `if (balance >= amount)` -> `UPDATE balance`) for balances, quotas, or single-use tokens. Use a single atomic conditional `UPDATE ... WHERE balance >= $1` or `SELECT ... FOR UPDATE` inside a transaction.',
      'Verify webhook signatures (e.g., `stripe.webhooks.constructEvent`) against the raw, unparsed request body (`req.rawBody` / `express.raw()`) before processing.',
      'Enforce uniqueness and idempotency at the database layer (`UNIQUE (coupon_id, user_id)` / idempotency key table) rather than in application memory.',
    ],
    forbiddenSinks: [
      'if (user.balance >= cost) { await db.user.update({ balance: user.balance - cost }); }',
      'stripe.webhooks.constructEvent(JSON.stringify(req.body), sig, secret) (re-serialized JSON breaks HMAC)',
    ],
    securePatterns: [
      'Atomic Balance Deduction: UPDATE wallets SET balance = balance - $1 WHERE user_id = $2 AND balance >= $1 RETURNING balance',
      'Stripe Webhook Verification: stripe.webhooks.constructEvent(req.rawBody, req.headers["stripe-signature"], process.env.STRIPE_WEBHOOK_SECRET)',
    ],
  },

  crypto: {
    id: 'crypto',
    title: 'Cryptography, Randomness, Secrets & TLS',
    cwe: 'CWE-327',
    keywords: ['crypto', 'encryption', 'random', 'token', 'secret', 'key', 'tls', 'ssl', 'certificate', 'hash', 'md5', 'sha1', 'aes'],
    packs: ['crypto', 'secret', 'js', 'py', 'go', 'java'],
    rulePatterns: [/crypto/i, /tls/i, /random/i, /cipher/i, /hash/i, /secret/i],
    invariants: [
      j('Generate tokens, nonces, and reset codes with CSPRNG (crypto.randomBytes, crypto.randomUUID, Python secrets); never ', 'Math.', 'random() or random.random().'),
      'Use authenticated encryption (`AES-256-GCM` or `ChaCha20-Poly1305`) with a unique 12-byte nonce per encryption; never AES-ECB or unauthenticated CBC.',
      j('Never disable TLS certificate validation (', 'rejectUnauthorized: ', 'false, NODE_TLS_REJECT_UNAUTHORIZED=', '0, verify=', 'False, InsecureSkipVerify: ', 'true).'),
      'Load all API keys, private keys, and credentials from environment variables or a secret manager; never hardcode literals in source or tests.',
    ],
    forbiddenSinks: [
      j('Math.', 'random().toString(36)'),
      j('crypto.createCipheriv("aes-128-', 'ecb", ...)'),
      j('rejectUnauthorized: ', 'false / requests.get(url, verify=', 'False)'),
    ],
    securePatterns: [
      'CSPRNG Token (Node): crypto.randomBytes(32).toString("hex")',
      'CSPRNG Token (Python): secrets.token_urlsafe(32)',
    ],
  },

  xss: {
    id: 'xss',
    title: 'XSS, HTML Rendering, CORS & CSRF',
    cwe: 'CWE-79',
    keywords: ['xss', 'html', 'dom', 'react', 'dangerouslysetinnerhtml', 'innerhtml', 'template', 'cors', 'csrf', 'csp', 'header'],
    packs: ['js', 'py', 'go', 'java', 'php'],
    rulePatterns: [/xss/i, /innerhtml/i, /cors/i, /csrf/i, /template/i],
    invariants: [
      j('Never render unsanitized user HTML via ', 'dangerouslySet', 'InnerHTML, v-html, innerHTML, or mark_safe without passing it through DOMPurify/bleach first.'),
      'Validate user-supplied `href` / `src` attributes to allow only `https:`, `http:`, or `mailto:` schemes (blocking `javascript:` and `data:` URIs).',
      'Never reflect the request `Origin` header into `Access-Control-Allow-Origin` with `Access-Control-Allow-Credentials: true` unless verified against an exact origin allowlist.',
    ],
    forbiddenSinks: [
      j('dangerouslySet', 'InnerHTML={{ __html: userComment }}'),
      j('el.inner', 'HTML = req.query.msg'),
      j('res.setHeader("Access-Control-Allow-Origin", ', 'req.headers.origin)'),
    ],
    securePatterns: [
      j('Sanitized HTML: ', 'dangerouslySet', 'InnerHTML={{ __html: DOMPurify.sanitize(userHtml) }}'),
      'Safe Link Scheme: const isSafeUrl = (u) => /^https?:\\/\\//i.test(u);',
    ],
  },

  iac: {
    id: 'iac',
    title: 'Containers, Kubernetes, Terraform & CI/CD Pipelines',
    cwe: 'CWE-250',
    keywords: ['docker', 'dockerfile', 'compose', 'kubernetes', 'k8s', 'helm', 'terraform', 'iac', 'aws', 's3', 'iam', 'ci', 'github actions', 'workflow'],
    packs: ['dockerfile', 'compose', 'k8s', 'terraform', 'cfn', 'ci', 'gha'],
    rulePatterns: [/^(?:dockerfile|compose|k8s|terraform|cfn|ci|gha)\//i],
    invariants: [
      'Run containers as a non-root `USER`, drop `ALL` capabilities, set `readOnlyRootFilesystem: true`, and never set `privileged: true` or `network_mode: "host"`.',
      'Pin third-party GitHub Actions to full 40-character commit SHAs (`uses: owner/repo@<40-char-sha>`) and declare minimal `permissions: contents: read`.',
      'Never interpolate `${{ github.event.pull_request.title }}` or issue/comment bodies directly inside a `run:` shell block in GitHub Actions; pass them via `env:` variables.',
      'Enable encryption at rest (`encrypted = true` / `ServerSideEncryptionConfiguration`) and block public access (`0.0.0.0/0` on SSH/RDP/DB ports) across Terraform and CloudFormation.',
    ],
    forbiddenSinks: [
      'privileged: true / network_mode: "host"',
      'uses: third-party/action@v1 (mutable tag)',
      'run: echo "${{ github.event.issue.title }}"',
      'cidr_blocks = ["0.0.0.0/0"] on port 22, 3389, 5432, 6379',
    ],
    securePatterns: [
      'GitHub Actions Safe Env: env:\\n  PR_TITLE: ${{ github.event.pull_request.title }}\\nrun: echo "$PR_TITLE"',
      'Container SecurityContext: securityContext: { allowPrivilegeEscalation: false, runAsNonRoot: true, capabilities: { drop: ["ALL"] } }',
    ],
  },
};

export const FRAMEWORK_GUIDES = {
  express: {
    id: 'express',
    name: 'Express / Node.js',
    invariants: [
      'Mount authentication and tenant-context middleware at the router level (`router.use(requireAuth)`), not per-route where a new route can forget it.',
      'Validate `req.body`, `req.query`, and `req.params` with a strict schema (Zod/Valibot) before reaching controller logic; reject unexpected object/array shapes.',
      'Use `helmet()` for baseline security headers and configure `express.json({ limit: "100kb" })` to prevent payload DoS.',
    ],
  },
  nextjs: {
    id: 'nextjs',
    name: 'Next.js (App Router & Server Actions)',
    invariants: [
      'Treat every `"use server"` function (Server Action) as a public POST endpoint: verify `await auth()` and validate arguments with Zod inside the function itself.',
      'Never rely solely on `middleware.ts` for authorization; verify session and tenant ownership inside the data-access layer (`dal.ts`) and Route Handlers (`app/api/**/route.ts`).',
      'Never prefix server secrets with `NEXT_PUBLIC_`; import `server-only` in modules that hold credentials or database clients.',
    ],
  },
  fastapi: {
    id: 'fastapi',
    name: 'FastAPI / Python',
    invariants: [
      'Enforce authentication via `Depends(get_current_user)` on the `APIRouter(dependencies=[...])` rather than relying on individual endpoint decorators.',
      'Define explicit Pydantic response/request models (`model_config = ConfigDict(extra="forbid")`) so internal fields (`hashed_password`, `is_admin`) are never mass-assigned or serialized.',
      'Run blocking I/O in `def` routes or `run_in_threadpool` and always pass `timeout=` to outbound `httpx.AsyncClient` / `requests` calls.',
    ],
  },
  django: {
    id: 'django',
    name: 'Django / DRF',
    invariants: [
      'Always chain `.filter(organization=request.user.organization)` on QuerySets; never look up by `pk` alone (`get_object_or_404(Model, pk=pk, organization=...)`).',
      'In Django REST Framework, set explicit `fields = [...]` on every `ModelSerializer` (never `fields = "__all__"` on user-writable serializers) and ensure `has_object_permission` is called.',
      'Never use `mark_safe()` or `|safe` on templates containing user-controlled fields.',
    ],
  },
  flask: {
    id: 'flask',
    name: 'Flask / Python',
    invariants: [
      'Never run with `debug=True` in production (`Werkzeug` interactive debugger allows arbitrary code execution).',
      'Never call `render_template_string(user_template)` with user input incorporated into the template string (Server-Side Template Injection); pass variables as keyword arguments to `render_template()`.',
    ],
  },
  gin: {
    id: 'gin',
    name: 'Go (Gin / Echo / Chi / net/http)',
    invariants: [
      'Configure `http.Server` with explicit `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, and `IdleTimeout`, and wrap request bodies with `http.MaxBytesReader`.',
      'Use `filepath.Clean` and verify `strings.HasPrefix(absTarget, absBase + string(filepath.Separator))` before serving files.',
      'Propagate `r.Context()` into every database query (`db.QueryContext(ctx, ...)`) and outbound HTTP request.',
    ],
  },
  spring: {
    id: 'spring',
    name: 'Spring Boot / Java',
    invariants: [
      'Use `@PreAuthorize` with method security enabled (`@EnableMethodSecurity`) and bind tenant/user IDs from `SecurityContextHolder` / `@AuthenticationPrincipal`.',
      'In JPA/Hibernate `@Query`, always use `:param` binding; never concatenate strings into JPQL or native queries.',
      'Disable XML external entities (`FEATURE_SECURE_PROCESSING`, disallow `DOCTYPE`) on all `DocumentBuilderFactory`, `SAXParserFactory`, and `XMLInputFactory` instances.',
    ],
  },
};

/**
 * Auto-detect frameworks/stacks present in the repository root.
 */
export function detectProjectStack(root) {
  const detected = new Set();
  try {
    const pkgPath = join(root, 'package.json');
    if (existsSync(pkgPath)) {
      const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));
      const deps = { ...pkg.dependencies, ...pkg.devDependencies };
      if (deps.next) detected.add('nextjs');
      if (deps.express) detected.add('express');
    }
  } catch {}

  try {
    for (const pyFile of ['requirements.txt', 'pyproject.toml', 'Pipfile']) {
      const p = join(root, pyFile);
      if (existsSync(p)) {
        const text = readFileSync(p, 'utf8').toLowerCase();
        if (text.includes('fastapi')) detected.add('fastapi');
        if (text.includes('django')) detected.add('django');
        if (text.includes('flask')) detected.add('flask');
      }
    }
  } catch {}

  try {
    const goMod = join(root, 'go.mod');
    if (existsSync(goMod)) {
      detected.add('gin');
    }
  } catch {}

  try {
    if (existsSync(join(root, 'pom.xml')) || existsSync(join(root, 'build.gradle')) || existsSync(join(root, 'build.gradle.kts'))) {
      detected.add('spring');
    }
  } catch {}

  return [...detected];
}

/**
 * Build a deterministic pre-edit security guide for a task/topic and stack.
 */
export function buildSecurityGuide({
  query = '',
  stack = null,
  root = process.cwd(),
  rules = [],
} = {}) {
  const normalizedQuery = String(query || '').trim().toLowerCase();
  const detectedStacks = detectProjectStack(root);
  const activeStacks = stack
    ? [stack.toLowerCase()].filter((s) => FRAMEWORK_GUIDES[s])
    : detectedStacks;

  // Match topics from query
  const matchedTopicKeys = [];
  if (normalizedQuery) {
    const tokens = normalizedQuery.split(/[\s,/_-]+/).filter(Boolean);
    for (const [key, topic] of Object.entries(SECURITY_TOPICS)) {
      if (
        key === normalizedQuery ||
        tokens.includes(key) ||
        topic.keywords.some((kw) => normalizedQuery.includes(kw) || tokens.includes(kw))
      ) {
        matchedTopicKeys.push(key);
      }
    }
  }

  // If no specific topic matched (or query was empty), include core high-signal topics
  const effectiveTopics = matchedTopicKeys.length > 0
    ? matchedTopicKeys.map((k) => SECURITY_TOPICS[k])
    : [SECURITY_TOPICS.auth, SECURITY_TOPICS.tenancy, SECURITY_TOPICS.sql, SECURITY_TOPICS.shell];

  const frameworks = activeStacks.map((s) => FRAMEWORK_GUIDES[s]).filter(Boolean);

  // Match relevant Airtight rules
  const matchedRules = [];
  if (rules.length > 0) {
    for (const r of rules) {
      const matchesTopic = effectiveTopics.some((t) =>
        t.packs.includes(r.pack) && t.rulePatterns.some((re) => re.test(r.id) || re.test(r.name))
      );
      if (matchesTopic) {
        matchedRules.push({
          id: r.id,
          name: r.name,
          severity: r.severity,
          tier: r.tier,
          cwe: r.cwe,
          fixable: Boolean(FIXERS[r.id]),
        });
      }
    }
  }

  // Check if project has THREATS.md or CONTROLS.md
  const projectContext = {
    hasThreatsMd: existsSync(join(root, 'THREATS.md')),
    hasControlsMd: existsSync(join(root, 'CONTROLS.md')),
  };

  return {
    query: query || 'general',
    matchedTopics: effectiveTopics.map((t) => ({
      id: t.id,
      title: t.title,
      cwe: t.cwe,
      invariants: t.invariants,
      forbiddenSinks: t.forbiddenSinks,
      securePatterns: t.securePatterns,
    })),
    availableTopics: Object.keys(SECURITY_TOPICS),
    frameworks: frameworks.map((f) => ({
      id: f.id,
      name: f.name,
      invariants: f.invariants,
    })),
    enforcedRules: matchedRules.slice(0, 25),
    totalEnforcedRules: matchedRules.length,
    projectContext,
  };
}

/**
 * Render the pre-edit security guide in human & agent readable markdown/text.
 */
export function renderGuideText(guide) {
  const lines = [
    `airtight guide — pre-edit security invariants (${guide.query})`,
    `Topics: ${guide.matchedTopics.map((t) => `${t.id} (${t.cwe})`).join(', ')}`,
  ];

  if (guide.frameworks.length > 0) {
    lines.push(`Stack:  ${guide.frameworks.map((f) => f.name).join(', ')}`);
  }

  for (const t of guide.matchedTopics) {
    lines.push(`\n## ${t.title} [${t.cwe}]`);
    lines.push('Must-Hold Invariants:');
    for (const inv of t.invariants) {
      lines.push(`  - ${inv}`);
    }
    lines.push('Forbidden Sinks (blocked by edit hook):');
    for (const sink of t.forbiddenSinks) {
      lines.push(`  ✗ ${sink}`);
    }
    lines.push('Secure Idioms:');
    for (const pat of t.securePatterns) {
      lines.push(`  ✓ ${pat}`);
    }
  }

  for (const fw of guide.frameworks) {
    lines.push(`\n## Framework Guardrails: ${fw.name}`);
    for (const inv of fw.invariants) {
      lines.push(`  - ${inv}`);
    }
  }

  if (guide.enforcedRules.length > 0) {
    lines.push(`\n## Enforced Airtight Rules (${guide.totalEnforcedRules} active)`);
    for (const r of guide.enforcedRules.slice(0, 12)) {
      const hookTag = r.tier === 'immediate' ? '[hook]' : '[audit]';
      const fixTag = r.fixable ? ' [FIXABLE]' : '';
      lines.push(`  ${r.id.padEnd(36)} ${r.severity.padEnd(9)} ${hookTag}${fixTag}`);
    }
  }

  return lines.join('\n');
}

/**
 * Render ultra-concise compact guide for tight LLM context windows.
 */
export function renderGuideCompact(guide) {
  const lines = [
    `GUIDE query="${guide.query}" topics=[${guide.matchedTopics.map((t) => t.id).join(',')}] stack=[${guide.frameworks.map((f) => f.id).join(',')}] rules=${guide.totalEnforcedRules}`,
  ];
  for (const t of guide.matchedTopics) {
    for (const inv of t.invariants) lines.push(`[INVARIANT:${t.id}] ${inv}`);
    for (const sink of t.forbiddenSinks) lines.push(`[FORBIDDEN:${t.id}] ${sink}`);
    for (const pat of t.securePatterns) lines.push(`[SECURE:${t.id}] ${pat}`);
  }
  for (const fw of guide.frameworks) {
    for (const inv of fw.invariants) lines.push(`[STACK:${fw.id}] ${inv}`);
  }
  return lines.join('\n');
}
