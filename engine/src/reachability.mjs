// Lightweight import-level reachability for dependency advisories.
//
// This does NOT perform call-graph analysis and never claims a package is
// "not exploitable". It answers a narrower, honestly labeled question:
//   - imported-prod       direct import/require found in a non-test source file
//   - imported-test-only  import/require found only in test files
//   - transitive-only     not directly imported in source AND not a direct dep
//   - not-imported        direct dep with no static import found in source
//   - unknown             ecosystem mapping unreliable, no source tree, or cap hit
//
// Never suppress or hide an advisory based on this signal alone. A transitive
// dependency can still be executed through a parent package, and dynamic
// imports, plugins, CLI tools, or mismatched module aliases will not appear.

import { readdirSync, readFileSync, statSync } from 'node:fs';
import { extname, join, relative, resolve } from 'node:path';
import { SKIP_DIRS } from './lockfile.mjs';
import { isTestPath } from './testpath.mjs';

const MAX_FILES = 2000;
const MAX_FILE_BYTES = 512 * 1024;

const EXT_LANG = new Map([
  ['.js', 'js'], ['.mjs', 'js'], ['.cjs', 'js'],
  ['.jsx', 'js'], ['.ts', 'js'], ['.tsx', 'js'],
  ['.mts', 'js'], ['.cts', 'js'],
  ['.py', 'py'],
  ['.go', 'go'],
  ['.rs', 'rs'],
  ['.rb', 'rb'],
  ['.php', 'php'],
  ['.java', 'java'], ['.kt', 'java'],
  ['.cs', 'cs'],
]);

// Common PyPI distribution names whose top-level import differs from the package name.
const PYPI_IMPORT_ALIASES = new Map([
  ['pyyaml', 'yaml'],
  ['pillow', 'pil'],
  ['beautifulsoup4', 'bs4'],
  ['scikit-learn', 'sklearn'],
  ['opencv-python', 'cv2'],
  ['opencv-python-headless', 'cv2'],
  ['python-dateutil', 'dateutil'],
  ['python-dotenv', 'dotenv'],
  ['python-jose', 'jose'],
  ['python-multipart', 'multipart'],
  ['pyjwt', 'jwt'],
  ['pycryptodome', 'crypto'],
  ['pyopenssl', 'openssl'],
  ['protobuf', 'google'],
  ['psycopg2-binary', 'psycopg2'],
  ['attrs', 'attr'],
  ['msgpack-python', 'msgpack'],
  ['typing-extensions', 'typing_extensions'],
  ['pymysql', 'pymysql'],
  ['markupsafe', 'markupsafe'],
]);

const normalizePy = (s) => String(s || '').toLowerCase().replace(/[-_.]+/g, '-');
const normalizeRs = (s) => String(s || '').toLowerCase().replace(/-/g, '_');

function normalizeJsSpec(spec) {
  if (!spec || spec.startsWith('.') || spec.startsWith('/') || spec.startsWith('node:')) return null;
  if (spec.startsWith('@')) {
    const parts = spec.split('/');
    return parts.length >= 2 ? `${parts[0]}/${parts[1]}` : null;
  }
  return spec.split('/')[0];
}

function recordHit(map, key, file, line, isTest) {
  if (!key) return;
  let entry = map.get(key);
  if (!entry) {
    entry = { prod: null, test: null };
    map.set(key, entry);
  }
  if (isTest) {
    if (!entry.test) entry.test = { file, line };
  } else if (!entry.prod) {
    entry.prod = { file, line };
  }
}

function extractJsImports(text, rel, isTest, hits) {
  const lines = text.split('\n');
  const re = /(?:from\s+|require\s*\(\s*|import\s*\(\s*|^\s*import\s+)(["'])([^"']+)\1/g;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.trimStart().startsWith('//')) continue;
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(line)) !== null) {
      const pkg = normalizeJsSpec(m[2]);
      if (pkg) recordHit(hits.npm, pkg, rel, i + 1, isTest);
    }
  }
}

function extractPyImports(text, rel, isTest, hits) {
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trimStart();
    if (trimmed.startsWith('#')) continue;
    const mFrom = trimmed.match(/^from\s+([A-Za-z_][A-Za-z0-9_]*)(?:\.[A-Za-z0-9_.]*)?\s+import\b/);
    if (mFrom) {
      recordHit(hits.py, normalizePy(mFrom[1]), rel, i + 1, isTest);
      continue;
    }
    const mImp = trimmed.match(/^import\s+([A-Za-z_][A-Za-z0-9_.,\s]*)/);
    if (mImp) {
      for (const part of mImp[1].split(',')) {
        const mod = part.trim().split(/[\s.]/)[0];
        if (mod && /^[A-Za-z_][A-Za-z0-9_]*$/.test(mod)) {
          recordHit(hits.py, normalizePy(mod), rel, i + 1, isTest);
        }
      }
    }
  }
}

function extractGoImports(text, rel, isTest, hits) {
  const lines = text.split('\n');
  let inBlock = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].replace(/\/\/.*$/, '').trim();
    if (!line) continue;
    if (inBlock) {
      if (line.startsWith(')')) { inBlock = false; continue; }
      const m = line.match(/"([^"]+)"/);
      if (m && m[1].includes('.')) recordHit(hits.go, m[1], rel, i + 1, isTest);
      continue;
    }
    if (/^import\s*\($/.test(line)) { inBlock = true; continue; }
    const mSingle = line.match(/^import\s+(?:[A-Za-z0-9_.]+\s+)?"([^"]+)"/);
    if (mSingle && mSingle[1].includes('.')) recordHit(hits.go, mSingle[1], rel, i + 1, isTest);
  }
}

function extractRustImports(text, rel, isTest, hits) {
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trimStart();
    if (trimmed.startsWith('//')) continue;
    const m = trimmed.match(/^(?:pub\s+)?(?:use|extern\s+crate)\s+([A-Za-z_][A-Za-z0-9_]*)\b/);
    if (!m) continue;
    const crate = m[1];
    if (['std', 'core', 'alloc', 'self', 'super', 'crate'].includes(crate)) continue;
    recordHit(hits.rs, normalizeRs(crate), rel, i + 1, isTest);
  }
}

function extractRubyImports(text, rel, isTest, hits) {
  const lines = text.split('\n');
  const re = /^\s*require\s*\(?\s*(["'])([^"']+)\1/;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.trimStart().startsWith('#')) continue;
    const m = line.match(re);
    if (!m) continue;
    const spec = m[2].split('/')[0];
    if (spec) recordHit(hits.rb, spec.toLowerCase(), rel, i + 1, isTest);
  }
}

function extractPhpImports(text, rel, isTest, hits) {
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^\s*use\s+\\?([A-Za-z_][A-Za-z0-9_\\]*)/);
    if (!m) continue;
    const parts = m[1].split('\\').filter(Boolean);
    if (parts.length >= 2) {
      recordHit(hits.php, `${parts[0]}/${parts[1]}`.toLowerCase(), rel, i + 1, isTest);
    }
  }
}

function extractJavaImports(text, rel, isTest, hits) {
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^\s*import\s+(?:static\s+)?([A-Za-z_][A-Za-z0-9_.]*)/);
    if (!m) continue;
    const parts = m[1].split('.');
    if (parts.length >= 2) {
      recordHit(hits.java, `${parts[0]}.${parts[1]}`.toLowerCase(), rel, i + 1, isTest);
      if (parts.length >= 3) {
        recordHit(hits.java, `${parts[0]}.${parts[1]}.${parts[2]}`.toLowerCase(), rel, i + 1, isTest);
      }
    }
  }
}

function extractCsImports(text, rel, isTest, hits) {
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^\s*(?:global\s+)?using\s+(?:static\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*;/);
    if (!m) continue;
    recordHit(hits.cs, m[1].toLowerCase(), rel, i + 1, isTest);
  }
}

/**
 * Build a static import index for a directory tree.
 * Fails open on unreadable directories/files.
 */
export function buildImportIndex(rootDir, { maxFiles = MAX_FILES } = {}) {
  const absRoot = resolve(rootDir);
  const hits = {
    npm: new Map(),
    py: new Map(),
    go: new Map(),
    rs: new Map(),
    rb: new Map(),
    php: new Map(),
    java: new Map(),
    cs: new Map(),
  };
  let filesScanned = 0;
  let truncated = false;

  function walk(dir) {
    if (truncated) return;
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const entry of entries) {
      if (truncated) return;
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        walk(join(dir, entry.name));
        continue;
      }
      if (!entry.isFile()) continue;
      const lang = EXT_LANG.get(extname(entry.name).toLowerCase());
      if (!lang) continue;
      if (filesScanned >= maxFiles) { truncated = true; return; }
      const full = join(dir, entry.name);
      let st;
      try { st = statSync(full); } catch { continue; }
      if (st.size > MAX_FILE_BYTES) continue;
      let text;
      try { text = readFileSync(full, 'utf8'); } catch { continue; }
      filesScanned += 1;
      const rel = relative(absRoot, full).replace(/\\/g, '/');
      const isTest = isTestPath(rel);
      if (lang === 'js') extractJsImports(text, rel, isTest, hits);
      else if (lang === 'py') extractPyImports(text, rel, isTest, hits);
      else if (lang === 'go') extractGoImports(text, rel, isTest, hits);
      else if (lang === 'rs') extractRustImports(text, rel, isTest, hits);
      else if (lang === 'rb') extractRubyImports(text, rel, isTest, hits);
      else if (lang === 'php') extractPhpImports(text, rel, isTest, hits);
      else if (lang === 'java') extractJavaImports(text, rel, isTest, hits);
      else if (lang === 'cs') extractCsImports(text, rel, isTest, hits);
    }
  }

  walk(absRoot);
  return { root: absRoot, filesScanned, truncated, hits };
}

function lookupHit(index, ecosystem, name) {
  if (!index || !ecosystem || !name) return { matched: false, unreliable: true };
  if (ecosystem === 'npm') {
    const entry = index.hits.npm.get(name);
    return { matched: Boolean(entry), entry, unreliable: false };
  }
  if (ecosystem === 'PyPI') {
    const norm = normalizePy(name);
    const alias = PYPI_IMPORT_ALIASES.get(norm);
    const entry = index.hits.py.get(norm)
      || (alias ? index.hits.py.get(normalizePy(alias)) : null)
      || index.hits.py.get(norm.replace(/-/g, ''));
    return { matched: Boolean(entry), entry, unreliable: false };
  }
  if (ecosystem === 'Go') {
    let prod = null;
    let test = null;
    const prefix = `${name}/`;
    for (const [imp, val] of index.hits.go) {
      if (imp === name || imp.startsWith(prefix)) {
        if (val.prod && !prod) prod = val.prod;
        if (val.test && !test) test = val.test;
      }
    }
    const entry = (prod || test) ? { prod, test } : null;
    return { matched: Boolean(entry), entry, unreliable: false };
  }
  if (ecosystem === 'crates.io') {
    const entry = index.hits.rs.get(normalizeRs(name));
    return { matched: Boolean(entry), entry, unreliable: false };
  }
  if (ecosystem === 'RubyGems') {
    const lower = name.toLowerCase();
    const entry = index.hits.rb.get(lower) || index.hits.rb.get(lower.replace(/-/g, '_'));
    return { matched: Boolean(entry), entry, unreliable: false };
  }
  // Positive-only heuristic matching for ecosystems whose import namespace may
  // not match the package identifier verbatim.
  if (ecosystem === 'Packagist') {
    const entry = index.hits.php.get(name.toLowerCase());
    return { matched: Boolean(entry), entry, unreliable: true };
  }
  if (ecosystem === 'Maven') {
    const [groupId = ''] = name.split(':');
    const g = groupId.toLowerCase();
    let prod = null;
    let test = null;
    for (const [imp, val] of index.hits.java) {
      if (g && (imp === g || g.startsWith(`${imp}.`) || imp.startsWith(`${g}.`))) {
        if (val.prod && !prod) prod = val.prod;
        if (val.test && !test) test = val.test;
      }
    }
    const entry = (prod || test) ? { prod, test } : null;
    return { matched: Boolean(entry), entry, unreliable: true };
  }
  if (ecosystem === 'NuGet') {
    const lower = name.toLowerCase();
    let prod = null;
    let test = null;
    for (const [ns, val] of index.hits.cs) {
      if (ns === lower || ns.startsWith(`${lower}.`)) {
        if (val.prod && !prod) prod = val.prod;
        if (val.test && !test) test = val.test;
      }
    }
    const entry = (prod || test) ? { prod, test } : null;
    return { matched: Boolean(entry), entry, unreliable: true };
  }
  return { matched: false, unreliable: true };
}

/**
 * Classify import-level reachability for one dependency advisory.
 * Returns { status, evidence, note }.
 */
export function classifyReachability(index, { ecosystem, name, direct }) {
  if (!index || index.filesScanned === 0) {
    return {
      status: 'unknown',
      evidence: null,
      note: 'no source files scanned for imports',
    };
  }
  const { matched, entry, unreliable } = lookupHit(index, ecosystem, name);
  if (matched && entry?.prod) {
    return {
      status: 'imported-prod',
      evidence: `${entry.prod.file}:${entry.prod.line}`,
      note: 'directly imported in non-test source (call-graph reachability not analyzed)',
    };
  }
  if (matched && entry?.test) {
    return {
      status: 'imported-test-only',
      evidence: `${entry.test.file}:${entry.test.line}`,
      note: 'imported only in test files among scanned sources (call-graph reachability not analyzed)',
    };
  }
  if (index.truncated) {
    return {
      status: 'unknown',
      evidence: null,
      note: `import scan capped at ${index.filesScanned} files`,
    };
  }
  if (unreliable) {
    return {
      status: 'unknown',
      evidence: null,
      note: `static import mapping for ${ecosystem} is positive-only; no matching import found`,
    };
  }
  if (direct === false) {
    return {
      status: 'transitive-only',
      evidence: null,
      note: 'not directly imported; may still be invoked by a parent dependency',
    };
  }
  if (direct === true) {
    return {
      status: 'not-imported',
      evidence: null,
      note: 'no static import found (could be dynamic import, CLI tool, plugin, or alias)',
    };
  }
  return {
    status: 'unknown',
    evidence: null,
    note: 'no static import found and direct/transitive status is unknown',
  };
}
