// Component inventory: the runtimes, base images and managed services a repo
// declares, found in Terraform, Dockerfiles, compose/Kubernetes manifests and
// runtime pin files.
//
// A component is { product, version, file, line, label } where `product` is an
// endoflife.date slug. Whatever cannot be resolved to a concrete version (an
// unset variable, a `latest` tag) goes in `unresolved` with the reason, so the
// report can say "not checked" instead of omitting it.

import { readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, join, relative, resolve } from 'node:path';
import { SKIP_DIRS } from './lockfile.mjs';
import { parseBlocks, collectVariables, resolveAttr, stripComments } from './hcl.mjs';
import { scanInfraTs } from './infra-ts.mjs';

const MAX_BYTES = 1024 * 1024;

// Docker image name (after registry and "library/" are stripped) -> product.
const IMAGE_PRODUCTS = {
  node: 'nodejs', python: 'python', golang: 'go', ruby: 'ruby', php: 'php',
  postgres: 'postgresql', mysql: 'mysql', mariadb: 'mariadb', mongo: 'mongodb',
  redis: 'redis', memcached: 'memcached', nginx: 'nginx', rabbitmq: 'rabbitmq',
  alpine: 'alpine-linux', ubuntu: 'ubuntu', debian: 'debian',
  'eclipse-temurin': 'eclipse-temurin', elasticsearch: 'elasticsearch',
  'apache/airflow': 'apache-airflow',
};

// Packages that are themselves a product with a published support policy.
const PACKAGE_PRODUCTS = {
  PyPI: { 'apache-airflow': 'apache-airflow', django: 'django' },
  npm: { '@nestjs/core': 'nestjs', 'ember-source': 'emberjs', react: 'react', '@angular/core': 'angular' },
};

// Tool names in mise / asdf files -> product.
const TOOL_PRODUCTS = { node: 'nodejs', nodejs: 'nodejs', python: 'python', go: 'go', golang: 'go', ruby: 'ruby', postgres: 'postgresql', redis: 'redis', pnpm: 'pnpm' };

/** Lambda runtime id for an AWS Lambda base image tag, or null. */
function lambdaRuntime(family, tag) {
  const v = tagVersion(tag);
  if (!v) return null;
  if (family === 'nodejs') return `nodejs${v.split('.')[0]}.x`;
  if (family === 'python') return `python${v.split('.').slice(0, 2).join('.')}`;
  return null;
}

// Managed-database engines -> endoflife.date product.
const RDS_PRODUCTS = {
  postgres: 'amazon-rds-postgresql', mysql: 'amazon-rds-mysql', mariadb: 'amazon-rds-mariadb',
  'aurora-postgresql': 'amazon-aurora-postgresql', 'aurora-mysql': 'amazon-aurora-mysql',
};

/** Which TypeScript files are infrastructure definitions (SST, Pulumi, CDK-style stacks). */
export function isInfraTsPath(name, relPath) {
  return name === 'sst.config.ts' || /(^|\/)(infra[\w-]*|infrastructure|iac|stacks|deploy|cdk|pulumi)\//.test(relPath);
}

const walkFiles = (root) => {
  const out = [];
  const walk = (dir) => {
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) walk(join(dir, e.name)); }
      else if (e.isFile()) out.push(join(dir, e.name));
    }
  };
  walk(root);
  return out;
};

const read = (f) => {
  try { return statSync(f).size > MAX_BYTES ? null : readFileSync(f, 'utf8'); } catch { return null; }
};

/** "docker.io/library/node:18.12-alpine@sha256:..." -> { name, tag } */
export function splitImage(ref) {
  let r = String(ref).trim().replace(/@sha256:[a-f0-9]+$/i, '');
  const slash = r.lastIndexOf('/');
  const colon = r.lastIndexOf(':');
  let tag = null;
  if (colon > slash) { tag = r.slice(colon + 1); r = r.slice(0, colon); }
  const parts = r.split('/');
  if (parts.length > 1 && /[.:]/.test(parts[0])) parts.shift();       // registry host
  if (parts[0] === 'library') parts.shift();
  if (parts.length === 3 && parts[0] === 'docker' && parts[1] === 'library') parts.splice(0, 2); // public.ecr.aws/docker/library/x
  return { name: parts.join('/'), tag };
}

const tagVersion = (tag) => (tag ? (tag.match(/^v?(\d+(?:\.\d+)*)/) || [])[1] || null : null);

function fromImage(ref, ctx) {
  const { name, tag } = splitImage(ref);
  const lambda = name.match(/^lambda\/(\w+)$/);
  if (lambda) {
    const runtime = lambdaRuntime(lambda[1], tag);
    if (runtime) ctx.components.push({ product: 'aws-lambda', version: runtime, file: ctx.file, line: ctx.line, label: `Lambda image ${name}:${tag}` });
    else ctx.unresolved.push({ file: ctx.file, line: ctx.line, what: `Lambda image ${name}`, reason: tag ? `tag "${tag}" does not map to a Lambda runtime` : 'no tag' });
    return;
  }
  const product = IMAGE_PRODUCTS[name];
  if (!product) { ctx.unmapped.add(name || ref); return; }
  const version = tagVersion(tag);
  if (!version) {
    ctx.unresolved.push({ file: ctx.file, line: ctx.line, what: `image ${name}`, reason: tag ? `tag "${tag}" does not name a version` : 'no tag (mutable latest)' });
    return;
  }
  ctx.components.push({ product, version, file: ctx.file, line: ctx.line, label: `image ${name}:${tag}` });
}

function scanDockerfile(text, file, components, unresolved, unmapped) {
  const args = {};
  const stages = new Set();
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i].trim();
    let m = line.match(/^ARG\s+(\w+)(?:=(.*))?$/i);
    if (m && m[2] !== undefined) { args[m[1]] = m[2].replace(/^["']|["']$/g, ''); continue; }
    m = line.match(/^FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?/i);
    if (!m) continue;
    const alias = m[2];
    let ref = m[1];
    if (alias) stages.add(alias.toLowerCase());
    if (ref.toLowerCase() === 'scratch' || stages.has(ref.toLowerCase())) { if (alias) stages.add(alias.toLowerCase()); continue; }
    ref = ref.replace(/\$\{(\w+)(?::-([^}]*))?\}|\$(\w+)/g, (_x, a, dflt, b) => args[a || b] ?? dflt ?? `\u0000${a || b}`);
    if (ref.includes('\u0000')) {
      unresolved.push({ file, line: i + 1, what: `FROM ${m[1]}`, reason: `build arg ${ref.split('\u0000')[1].split(/[^\w]/)[0]} has no default` });
      continue;
    }
    fromImage(ref, { file, line: i + 1, components, unresolved, unmapped });
  }
}

function scanYamlImages(text, file, components, unresolved, unmapped) {
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    const rt = lines[i].match(/^\s*-?\s*[Rr]untime:\s*["']?((?:nodejs\d+\.x|python3\.\d+))["']?\s*$/);
    if (rt) { components.push({ product: 'aws-lambda', version: rt[1], file, line: i + 1, label: 'Lambda runtime' }); continue; }
    const m = lines[i].match(/^\s*-?\s*image:\s*["']?([^\s"'#]+)["']?/);
    if (!m) continue;
    // Compose: ${VAR:-default} is the image that runs unless overridden.
    const ref = m[1].replace(/\$\{\w+:?-([^}]+)\}/g, '$1');
    if (ref.includes('{{') || ref.includes('${')) {
      unresolved.push({ file, line: i + 1, what: `image ${m[1]}`, reason: 'templated value' });
      continue;
    }
    fromImage(ref, { file, line: i + 1, components, unresolved, unmapped });
  }
}

function scanRuntimeFile(name, text, file, components, unresolved) {
  if (name === '.nvmrc' || name === '.node-version') {
    const v = (text.trim().match(/^v?(\d+(?:\.\d+)*)/) || [])[1];
    if (v) components.push({ product: 'nodejs', version: v, file, line: 1, label: name });
    else unresolved.push({ file, line: 1, what: name, reason: `"${text.trim().slice(0, 20)}" is not a version` });
  } else if (name === '.tool-versions') {
    text.split('\n').forEach((l, i) => {
      const m = l.trim().match(/^(\w+)\s+v?(\d+(?:\.\d+)*)/);
      if (m && TOOL_PRODUCTS[m[1]]) components.push({ product: TOOL_PRODUCTS[m[1]], version: m[2], file, line: i + 1, label: `.tool-versions ${m[1]}` });
    });
  } else if (/^\.?mise(\.[\w-]+)?\.toml$/.test(name)) {
    let inTools = false;
    stripComments(text).split('\n').forEach((l, i) => {
      const sec = l.match(/^\s*\[([^\]]+)\]/);
      if (sec) { inTools = sec[1].trim() === 'tools'; return; }
      if (!inTools) return;
      const m = l.match(/^\s*"?([\w:@/.-]+)"?\s*=\s*(?:"([^"]*)"|\{[^}]*\bversion\s*=\s*"([^"]*)")/);
      const product = m && TOOL_PRODUCTS[m[1]];
      if (!product) return;
      const v = (m[2] ?? m[3] ?? '').trim();
      const ver = (v.match(/^v?(\d+(?:\.\d+)*)$/) || [])[1];
      if (ver) components.push({ product, version: ver, file, line: i + 1, label: `${name} ${m[1]}` });
      else unresolved.push({ file, line: i + 1, what: `${name} ${m[1]}`, reason: `"${v}" is not a pinned version` });
    });
  } else if (name === 'package.json') {
    try {
      const node = JSON.parse(text)?.engines?.node;
      const m = typeof node === 'string' ? node.trim().match(/^[\^~]?v?(\d+(?:\.\d+)*)(?:\.x)?$/) : null;
      if (m) components.push({ product: 'nodejs', version: m[1], file, line: 1, label: 'package.json engines.node' });
    } catch { /* not our problem */ }
  }
}

function scanTerraformDir(files, rel, components, unresolved) {
  const parsed = files.tf.map((f) => ({ f, blocks: parseBlocks(read(f) || '') }));
  const vars = collectVariables(parsed.map((p) => p.blocks), files.tfvars.map((f) => read(f) || ''));

  const emit = (block, f, attr, product, transform = (v) => v, label) => {
    const r = resolveAttr(block, attr, vars);
    if (!r) return false;
    if (r.unresolved) {
      unresolved.push({ file: rel(f), line: r.line, what: `${label} ${attr}`, reason: r.unresolved });
      return true;
    }
    for (const v of r.values) {
      const version = transform(v);
      if (version) components.push({ product: typeof product === 'function' ? product(v) : product, version, file: rel(f), line: r.line, label });
    }
    return true;
  };

  for (const { f, blocks } of parsed) {
    for (const b of blocks) {
      const name = b.labels.join('.');
      if (b.type === 'resource') {
        const t = b.labels[0];
        if (t === 'aws_eks_cluster') emit(b, f, 'version', 'amazon-eks', (v) => v, name);
        else if (t === 'aws_db_instance' || t === 'aws_rds_cluster') {
          const eng = resolveAttr(b, 'engine', vars);
          const product = eng?.values?.[0] ? RDS_PRODUCTS[eng.values[0]] : null;
          if (product) emit(b, f, 'engine_version', product, (v) => v, name);
          else if (b.attrs.has('engine_version') && eng?.values?.[0] === undefined) {
            unresolved.push({ file: rel(f), line: b.attrs.get('engine_version').line, what: `${name} engine_version`, reason: 'engine is not resolvable' });
          }
        } else if (t === 'aws_opensearch_domain') {
          emit(b, f, 'engine_version',
            (v) => (/^Elasticsearch_/i.test(v) ? 'amazon-elasticsearch' : 'amazon-opensearch'),
            (v) => v.replace(/^(OpenSearch|Elasticsearch)_/i, ''), name);
        } else if (t === 'aws_elasticsearch_domain') {
          emit(b, f, 'elasticsearch_version', 'amazon-elasticsearch', (v) => v, name);
        } else if (t === 'aws_lambda_function') {
          emit(b, f, 'runtime', 'aws-lambda', (v) => v, name);
        }
      } else if (b.type === 'module') {
        const src = resolveAttr(b, 'source', vars)?.values?.[0] || '';
        if (/eks/i.test(src) && b.attrs.has('cluster_version')) emit(b, f, 'cluster_version', 'amazon-eks', (v) => v, `module.${name}`);
        const eng = resolveAttr(b, 'engine', vars)?.values?.[0];
        if (eng && RDS_PRODUCTS[eng] && b.attrs.has('engine_version')) emit(b, f, 'engine_version', RDS_PRODUCTS[eng], (v) => v, `module.${name}`);
      }
    }
  }
}

/**
 * @returns {{ components: object[], unresolved: object[], unmapped: string[], tfPins: number }}
 */
export function extractComponents(root) {
  const abs = resolve(root);
  const components = [];
  const unresolved = [];
  const unmapped = new Set();
  const rel = (f) => relative(abs, f).replace(/\\/g, '/');
  const tfDirs = new Map();
  let tfPins = 0;

  for (const f of walkFiles(abs)) {
    const name = basename(f);
    const dir = f.slice(0, f.length - name.length);
    if (name.endsWith('.tf') || name.endsWith('.tfvars')) {
      if (!tfDirs.has(dir)) tfDirs.set(dir, { tf: [], tfvars: [] });
      tfDirs.get(dir)[name.endsWith('.tf') ? 'tf' : 'tfvars'].push(f);
      continue;
    }
    if (/^(Dockerfile(\..+)?|.+\.Dockerfile|Containerfile)$/.test(name)) {
      const text = read(f);
      if (text) scanDockerfile(text, rel(f), components, unresolved, unmapped);
    } else if (/\.ya?ml$/.test(name)) {
      const text = read(f);
      if (text && /\bimage:|[Rr]untime:/.test(text)) scanYamlImages(text, rel(f), components, unresolved, unmapped);
    } else if (/\.(ts|mts)$/.test(name) && !/\.d\.ts$/.test(name) && isInfraTsPath(name, rel(f))) {
      const text = read(f);
      if (text) {
        const r = scanInfraTs(text, rel(f));
        for (const c of r.components) {
          if (c.image) fromImage(c.image, { file: c.file, line: c.line, components, unresolved, unmapped });
          else components.push(c);
        }
        unresolved.push(...r.unresolved);
      }
    } else if (['.nvmrc', '.node-version', '.tool-versions', 'package.json'].includes(name) || /^\.?mise(\.[\w-]+)?\.toml$/.test(name)) {
      const text = read(f);
      if (text) scanRuntimeFile(name, text, rel(f), components, unresolved);
    }
  }
  for (const files of tfDirs.values()) {
    scanTerraformDir(files, rel, components, unresolved);
    for (const f of files.tf) {
      const t = read(f) || '';
      tfPins += (t.match(/^\s*version\s*=\s*"[^"]+"/gm) || []).length;
    }
  }

  const seen = new Set();
  const unique = components.filter((c) => {
    const k = `${c.product}|${c.version}|${c.file}|${c.line}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
  return { components: unique, unresolved, unmapped: [...unmapped].sort(), tfPins };
}

/**
 * Libraries that are also a product with a support policy (Airflow, Django,
 * NestJS, Ember, React, Angular), from already-parsed lockfile dependencies.
 * Only the lockfile's own version counts: it is what is installed.
 */
export function componentsFromDependencies(deps, relPath = (f) => f) {
  const out = [];
  const seen = new Set();
  for (const d of deps) {
    const product = PACKAGE_PRODUCTS[d.ecosystem]?.[d.name];
    if (!product) continue;
    const k = `${product}|${d.version}|${d.lockfile}`;
    if (seen.has(k)) continue;
    seen.add(k);
    out.push({ product, version: d.version, file: relPath(d.lockfile), line: 1, label: `${d.ecosystem} package ${d.name}`, fromPackage: true });
  }
  return out;
}
