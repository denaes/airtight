// Infrastructure written as TypeScript: SST (`new sst.aws.Aurora(...)`) and raw
// Pulumi AWS resources (`new aws.rds.Instance(...)`). Like the HCL reader this is
// a literal reader, not an evaluator. It finds a resource's string-literal
// properties; a property that is absent, computed or stage-dependent is reported
// as unresolved rather than guessed.

import { stripComments } from './hcl.mjs';

const TS = { quotes: '\'"`', hash: false };

// Per-constructor: which properties name the version, and the product.
const RDS_ENGINES = {
  postgres: 'amazon-rds-postgresql', mysql: 'amazon-rds-mysql', mariadb: 'amazon-rds-mariadb',
  'aurora-postgresql': 'amazon-aurora-postgresql', 'aurora-mysql': 'amazon-aurora-mysql',
};
const AURORA_ENGINES = { postgres: 'amazon-aurora-postgresql', mysql: 'amazon-aurora-mysql' };
const CACHE_ENGINES = { redis: 'amazon-elasticache-redis', valkey: 'valkey' };

/** Index of the matching close for the opener at `open`, string-aware. */
function matching(text, open) {
  const pairs = { '(': ')', '{': '}', '[': ']' };
  let depth = 0;
  let quote = null;
  for (let i = open; i < text.length; i += 1) {
    const c = text[i];
    if (quote) {
      if (c === '\\') i += 1;
      else if (c === quote) quote = null;
      continue;
    }
    if (c === '"' || c === "'" || c === '`') { quote = c; continue; }
    if (c === '(' || c === '{' || c === '[') depth += 1;
    else if (c === ')' || c === '}' || c === ']') {
      depth -= 1;
      if (depth === 0) return pairs[text[open]] === c ? i : -1;
    }
  }
  return -1;
}

/** Same length, same newlines, with everything nested deeper than the top object blanked. */
function topLevelOnly(obj) {
  let depth = 0;
  let quote = null;
  let out = '';
  for (let i = 0; i < obj.length; i += 1) {
    const c = obj[i];
    if (quote) {
      out += depth >= 2 ? (c === '\n' ? c : ' ') : c;
      if (c === '\\') { i += 1; out += depth >= 2 ? ' ' : obj[i] ?? ''; }
      else if (c === quote) quote = null;
      continue;
    }
    if (c === '"' || c === "'" || c === '`') { quote = c; out += depth >= 2 ? ' ' : c; continue; }
    if (c === '{' || c === '[' || c === '(') { depth += 1; out += depth >= 2 ? ' ' : c; continue; }
    if (c === '}' || c === ']' || c === ')') { out += depth >= 2 ? ' ' : c; depth -= 1; continue; }
    out += depth >= 2 && c !== '\n' ? ' ' : c;
  }
  return out;
}

const lineAt = (text, idx) => text.slice(0, idx).split('\n').length;

function prop(flat, key) {
  const re = new RegExp(`(?:^|[\\s,{])${key}\\s*:\\s*(?:(['"\`])([^'"\`\\n]*)\\1|([A-Za-z_][\\w.$]*))`, 'm');
  const m = flat.match(re);
  if (!m) return null;
  return { index: m.index, value: m[2], ref: m[3] };
}

/**
 * @returns {{ components: object[], unresolved: object[] }}
 */
export function scanInfraTs(source, file) {
  const text = stripComments(source, TS);
  const components = [];
  const unresolved = [];
  const isInfra = /\bsst\.aws\.|@pulumi\/aws|\bnew\s+aws\./.test(text);
  if (!isInfra) return { components, unresolved };

  const add = (product, version, line, label) => components.push({ product, version, file, line, label });
  const gap = (line, what, reason) => unresolved.push({ file, line, what, reason });

  const re = /\bnew\s+((?:sst\.aws|aws)\.[\w.]+)\s*\(/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    const type = m[1];
    const openParen = m.index + m[0].length - 1;
    const closeParen = matching(text, openParen);
    if (closeParen < 0) continue;
    const args = text.slice(openParen, closeParen + 1);
    const nameMatch = args.match(/^\(\s*(['"`])([^'"`]*)\1/);
    const label = `${type}${nameMatch ? ` "${nameMatch[2]}"` : ''}`;
    const brace = args.indexOf('{');
    const objStart = openParen + brace;
    const flat = brace >= 0 ? topLevelOnly(args.slice(brace)) : '';
    const at = (p) => lineAt(text, objStart + (p?.index ?? 0));
    const line = lineAt(text, m.index);

    const lit = (key) => {
      const p = prop(flat, key);
      return p ? { ...p, line: at(p) } : null;
    };
    const resolveOrGap = (p, what) => {
      if (!p) return null;
      if (p.value !== undefined) return p.value;
      gap(p.line, what, `${p.ref} is not a literal`);
      return null;
    };

    switch (type) {
      case 'sst.aws.Aurora': {
        const engine = resolveOrGap(lit('engine'), `${label} engine`) || 'postgres';
        const v = lit('version');
        const ver = resolveOrGap(v, `${label} version`);
        if (ver) add(AURORA_ENGINES[engine] || 'amazon-aurora-postgresql', ver, v.line, label);
        else if (!v) gap(line, label, 'database version is not pinned: the SST/AWS default applies');
        break;
      }
      case 'sst.aws.Postgres':
      case 'sst.aws.Mysql': {
        const product = type.endsWith('Postgres') ? 'amazon-rds-postgresql' : 'amazon-rds-mysql';
        const v = lit('version');
        const ver = resolveOrGap(v, `${label} version`);
        if (ver) add(product, ver, v.line, label);
        else if (!v) gap(line, label, 'database version is not pinned: the SST/AWS default applies');
        break;
      }
      case 'sst.aws.Redis':
      case 'sst.aws.Valkey': {
        const engine = type.endsWith('Valkey') ? 'valkey' : (lit('engine')?.value || 'redis');
        const v = lit('version');
        const ver = resolveOrGap(v, `${label} version`);
        if (ver) add(CACHE_ENGINES[engine] || 'amazon-elasticache-redis', ver, v.line, label);
        else if (!v) gap(line, label, 'cache version is not pinned: the SST/AWS default applies');
        break;
      }
      case 'sst.aws.OpenSearch': {
        const v = lit('version');
        const ver = resolveOrGap(v, `${label} version`);
        if (ver) add('amazon-opensearch', ver.replace(/^OpenSearch_/i, ''), v.line, label);
        else if (!v) gap(line, label, 'OpenSearch version is not pinned: the SST/AWS default applies');
        break;
      }
      case 'sst.aws.Function':
      case 'sst.aws.Cron': {
        const r = lit('runtime');
        const rt = resolveOrGap(r, `${label} runtime`);
        if (rt) add('aws-lambda', rt, r.line, label);
        else if (!r && type === 'sst.aws.Function') gap(line, label, 'Lambda runtime is not pinned: the SST default applies');
        break;
      }
      case 'aws.lambda.Function': {
        const r = lit('runtime');
        const rt = resolveOrGap(r, `${label} runtime`);
        if (rt) add('aws-lambda', rt, r.line, label);
        break;
      }
      case 'aws.rds.Instance':
      case 'aws.rds.Cluster': {
        const eng = resolveOrGap(lit('engine'), `${label} engine`);
        const v = lit('engineVersion');
        const ver = resolveOrGap(v, `${label} engineVersion`);
        const product = eng ? RDS_ENGINES[eng] : null;
        if (product && ver) add(product, ver, v.line, label);
        else if (product && !v) gap(line, label, 'engineVersion is not pinned: the AWS default applies');
        break;
      }
      case 'aws.elasticache.ReplicationGroup':
      case 'aws.elasticache.Cluster': {
        const eng = resolveOrGap(lit('engine'), `${label} engine`);
        const v = lit('engineVersion');
        const ver = resolveOrGap(v, `${label} engineVersion`);
        const product = eng ? CACHE_ENGINES[eng] : null;
        if (product && ver) add(product, ver, v.line, label);
        else if (product && !v) gap(line, label, 'engineVersion is not pinned: the AWS default applies');
        break;
      }
      case 'aws.opensearch.Domain':
      case 'aws.elasticsearch.Domain': {
        const v = lit('engineVersion') || lit('elasticsearchVersion');
        const ver = resolveOrGap(v, `${label} engineVersion`);
        if (ver) {
          add(/^Elasticsearch_/i.test(ver) || type === 'aws.elasticsearch.Domain' ? 'amazon-elasticsearch' : 'amazon-opensearch',
            ver.replace(/^(OpenSearch|Elasticsearch)_/i, ''), v.line, label);
        }
        break;
      }
      case 'aws.eks.Cluster': {
        const v = lit('version');
        const ver = resolveOrGap(v, `${label} version`);
        if (ver) add('amazon-eks', ver, v.line, label);
        break;
      }
      default: {
        // Containers: `image: 'repo/name:tag'` on Service/Task/Cluster resources.
        const img = lit('image');
        if (img?.value) components.push({ image: img.value, file, line: img.line, label });
      }
    }
  }

  // Image references held in constants: `const PSQL_IMAGE = 'postgres:17-alpine'`.
  const constRe = /\b(?:const|let|var)\s+(\w*IMAGE\w*)\s*(?::\s*string)?\s*=\s*(['"`])([^'"`\n]+)\2/g;
  while ((m = constRe.exec(text)) !== null) {
    if (m[3].includes('${')) { gap(lineAt(text, m.index), m[1], 'image reference is templated'); continue; }
    components.push({ image: m[3], file, line: lineAt(text, m.index), label: m[1] });
  }
  return { components, unresolved };
}
