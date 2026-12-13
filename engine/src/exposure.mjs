// Derive whether a repo's infrastructure puts something on the internet, from
// the infrastructure files themselves. Evidence of public exposure is
// positive: no evidence means `unknown`, never `internal`, because an absent
// signal is not proof of a private network. Only a declaration in
// .airtight/assets.json can say `internal`.
//
// This is repo-level, not per service: one public load balancer makes the whole
// repo `internet-facing`. That is deliberate and conservative for ranking.
// Local-development files (docker-compose, test and example paths) are ignored,
// because a published port there is a developer laptop, not production.

import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join, relative, basename } from 'node:path';
import { parseBlocks, resolveAttr, collectVariables, stripComments } from './hcl.mjs';
import { extractIngressRules } from './correlate.mjs';
import { isInfraTsPath } from './components.mjs';
import { SKIP_DIRS } from './lockfile.mjs';

const MAX_EVIDENCE = 12;
const DEV_PATH = /(^|\/)(tests?|__tests__|e2e|examples?|samples?|fixtures?|local|dev|playground)(\/|$)|\.(test|spec)\./i;

const read = (f) => { try { return readFileSync(f, 'utf8'); } catch { return null; } };

function* walk(dir) {
  let entries;
  try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) yield* walk(join(dir, e.name)); }
    else if (e.isFile()) yield join(dir, e.name);
  }
}

// ---- Terraform --------------------------------------------------------------

function terraformEvidence(files, rel) {
  const out = [];
  const parsed = files.tf.map((f) => ({ f, blocks: parseBlocks(read(f) || '') }));
  const vars = collectVariables(parsed.map((p) => p.blocks), files.tfvars.map((f) => read(f) || ''));
  for (const { f, blocks } of parsed) {
    for (const b of blocks) {
      if (b.type !== 'resource') continue;
      const kind = b.labels[0];
      const at = { file: rel(f), line: b.line };
      if (kind === 'aws_lb' || kind === 'aws_alb') {
        const internal = resolveAttr(b, 'internal', vars);
        // `internal` defaults to false: an unset load balancer faces the internet.
        if (!internal?.values?.includes('true')) out.push({ ...at, what: `${kind}.${b.labels[1]} is not internal` });
      } else if (kind === 'aws_lambda_function_url') {
        const auth = resolveAttr(b, 'authorization_type', vars);
        if (auth?.values?.includes('NONE')) out.push({ ...at, what: `Lambda function URL ${b.labels[1]} with no authorization` });
      } else if (kind === 'aws_cloudfront_distribution') {
        out.push({ ...at, what: `CloudFront distribution ${b.labels[1]}` });
      } else if (kind === 'aws_api_gateway_rest_api' || kind === 'aws_apigatewayv2_api') {
        out.push({ ...at, what: `API Gateway ${b.labels[1]}` });
      }
    }
  }
  return out;
}

// ---- SST / Pulumi TypeScript --------------------------------------------------

const PUBLIC_COMPONENTS = /\bnew\s+sst\.aws\.(StaticSite|Nextjs|Remix|Astro|SvelteKit|SolidStart|TanStackStart|Router|ApiGatewayV[12]|Cdn|Bucket)\b|\bnew\s+(?:aws|awsx)\.(?:cloudfront\.Distribution|apigatewayv2\.Api|apigateway\.RestApi)\b/;

function sstEvidence(text, file) {
  const src = stripComments(text, { quotes: '\'"`', hash: false });
  const lines = src.split('\n');
  const out = [];
  const publicBucket = /\bnew\s+sst\.aws\.Bucket\b/;
  for (let i = 0; i < lines.length; i += 1) {
    const l = lines[i];
    const at = { file, line: i + 1 };
    const comp = l.match(PUBLIC_COMPONENTS);
    if (comp && !publicBucket.test(l)) {
      out.push({ ...at, what: comp[0].replace(/^new\s+/, '') });
      continue;
    }
    if (/\bpublic\s*:\s*true\b/.test(l)) out.push({ ...at, what: 'load balancer or resource with public: true' });
    else if (/\burl\s*:\s*(true|\{)/.test(l) && /\bFunction\b|handler/.test(lines.slice(Math.max(0, i - 8), i + 1).join('\n'))) {
      out.push({ ...at, what: 'Lambda function with a public URL' });
    } else if (/\b(0\.0\.0\.0\/0|::\/0)\b/.test(l)) {
      // Only an ingress rule counts: outbound 0.0.0.0/0 is ordinary egress.
      const before = lines.slice(Math.max(0, i - 10), i + 1).join('\n');
      const last = [...before.matchAll(/\b(ingress|egress)\b/g)].pop();
      if (last && last[1] === 'ingress') out.push({ ...at, what: 'ingress open to 0.0.0.0/0' });
    }
  }
  return out;
}

// ---- Declared override --------------------------------------------------------

function declared(abs) {
  const p = join(abs, '.airtight', 'assets.json');
  if (!existsSync(p)) return null;
  try {
    const data = JSON.parse(readFileSync(p, 'utf8'));
    const v = String(data.exposure || '').toLowerCase();
    if (['internet-facing', 'internet', 'public', 'external'].includes(v)) return { level: 'internet-facing', file: '.airtight/assets.json' };
    if (['internal', 'private'].includes(v)) return { level: 'internal', file: '.airtight/assets.json' };
    if (v === 'unknown') return { level: 'unknown', file: '.airtight/assets.json' };
  } catch { /* an unreadable declaration is not a declaration */ }
  return null;
}

/**
 * @returns {{ level: 'internet-facing'|'internal'|'unknown', source: 'declared'|'derived'|'none',
 *             evidence: {file:string, line:number, what:string}[], evidenceCount: number, ignored: string[] }}
 */
export function deriveExposure(abs) {
  const decl = declared(abs);
  if (decl) {
    return { level: decl.level, source: 'declared', evidence: [{ file: decl.file, line: 1, what: `declared ${decl.level}` }], evidenceCount: 1, ignored: [] };
  }
  const rel = (f) => relative(abs, f).replace(/\\/g, '/');
  const evidence = [];
  const ignored = [];
  const tfDirs = new Map();

  for (const f of walk(abs)) {
    const r = rel(f);
    const name = basename(f);
    if (DEV_PATH.test(r)) { if (/\.(tf|ya?ml)$|^sst\.config|infra/i.test(r)) ignored.push(r); continue; }
    if (name.endsWith('.tf') || name.endsWith('.tfvars')) {
      const dir = f.slice(0, f.length - name.length);
      if (!tfDirs.has(dir)) tfDirs.set(dir, { tf: [], tfvars: [] });
      tfDirs.get(dir)[name.endsWith('.tf') ? 'tf' : 'tfvars'].push(f);
    } else if (/\.(ts|mts)$/.test(name) && !/\.d\.ts$/.test(name) && isInfraTsPath(name, r)) {
      const text = read(f);
      if (text) evidence.push(...sstEvidence(text, r));
    }
  }
  for (const files of tfDirs.values()) evidence.push(...terraformEvidence(files, rel));

  // Security-group, Kubernetes and CloudFormation ingress, via the same static
  // extraction `correlate` uses. Compose is skipped: it describes a laptop.
  try {
    for (const rule of extractIngressRules(['.'], { root: abs })) {
      if (!rule.isPublic || rule.source === 'compose' || DEV_PATH.test(rule.file)) continue;
      const kind = { terraform: 'security group', k8s: 'Kubernetes service or ingress', cfn: 'CloudFormation' }[rule.source] || rule.source;
      evidence.push({ file: String(rule.file).replace(/\\/g, '/'), line: rule.line || 1, what: `${kind} open to the internet (${rule.cidr}${rule.fromPort ? `, port ${rule.fromPort}` : ''})` });
    }
  } catch { /* the static extractor failing must not break exposure; it adds evidence, never removes it */ }

  const seen = new Set();
  const unique = evidence.filter((e) => { const k = `${e.file}:${e.line}:${e.what}`; if (seen.has(k)) return false; seen.add(k); return true; });
  return {
    level: unique.length ? 'internet-facing' : 'unknown',
    source: unique.length ? 'derived' : 'none',
    evidence: unique.slice(0, MAX_EVIDENCE),
    evidenceCount: unique.length,
    ignored: [...new Set(ignored)].slice(0, 5),
  };
}
