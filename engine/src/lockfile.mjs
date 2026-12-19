// Lockfile detection and parsing across ecosystems.
//
// Supports:
//   npm:       package-lock.json (v1, v2, v3), bun.lock (JSONC)
//   yarn:      yarn.lock (v1 classic, v2 Berry)
//   pnpm:      pnpm-lock.yaml (v5, v6, v9, v10+ multi-doc)
//   Rust:      Cargo.lock (TOML)
//   Go:        go.sum
//   Python:    requirements*.txt, poetry.lock (TOML), uv.lock (TOML), Pipfile.lock (JSON)
//   PHP:       composer.lock (JSON)
//   Ruby:      Gemfile.lock
//   Java/JVM:  pom.xml, build.gradle, build.gradle.kts, gradle.lockfile
//   .NET:      packages.lock.json (NuGet v1/v2)

import { readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { parse as parseYaml, parseAllDocuments } from 'yaml';

export const SKIP_DIRS = new Set([
  '.git', 'node_modules', 'dist', 'build', 'out', '.next', '.nuxt', '.cache',
  'coverage', 'vendor', 'target', '.venv', 'venv', '__pycache__', '.tox',
  '.terraform', '.gradle', '.idea', '.airtight',
]);

const LOCKFILE_FILENAMES = new Set([
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'bun.lock',
  'Cargo.lock',
  'go.sum',
  'requirements.txt',
  'poetry.lock',
  'uv.lock',
  'Pipfile.lock',
  'composer.lock',
  'Gemfile.lock',
  'pom.xml',
  'build.gradle',
  'build.gradle.kts',
  'gradle.lockfile',
  'packages.lock.json',
]);

/**
 * Recursively scans root for supported lockfiles, skipping build and cache directories.
 * Returns an array of absolute paths to found lockfiles.
 */
export function detectLockfiles(root) {
  const found = [];
  function walk(dir) {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        walk(join(dir, entry.name));
      } else if (entry.isFile()) {
        if (LOCKFILE_FILENAMES.has(entry.name) || isRequirementsName(entry.name)) {
          found.push(join(dir, entry.name));
        }
      }
    }
  }
  walk(resolve(root));
  return found;
}

/**
 * Lockfiles under the given paths (directories are walked, a lockfile path is
 * taken as is). Scan targets, not the cwd: `detect some/dir` must report on
 * some/dir.
 */
export function detectLockfilesIn(paths, root = process.cwd()) {
  const found = new Set();
  for (const p of paths) {
    const abs = resolve(root, p);
    let st;
    try { st = statSync(abs); } catch { continue; }
    if (st.isDirectory()) {
      for (const f of detectLockfiles(abs)) found.add(f);
    } else if (st.isFile() && (LOCKFILE_FILENAMES.has(basename(abs)) || isRequirementsName(basename(abs)))) {
      found.add(abs);
    }
  }
  return [...found];
}

// Manifests and lockfiles of ecosystems this engine cannot read yet. They are
// reported so a report can say "not covered" instead of looking clean.
const UNSUPPORTED = new Map([
  ['bun.lockb', 'JavaScript (Bun binary)'],
  ['mix.lock', 'Elixir (Hex)'],
  ['pubspec.lock', 'Dart (pub)'],
  ['Podfile.lock', 'Swift/Obj-C (CocoaPods)'],
  ['Package.resolved', 'Swift (SwiftPM)'],
]);

/**
 * Manifests under the given directories that airtight does not parse, as
 * [{ file, ecosystem }]. Also flags a package.json with no lockfile beside it:
 * nothing is pinned there, so nothing can be checked.
 */
export function detectUncovered(paths, root = process.cwd()) {
  const out = [];
  const seen = new Set();
  function walk(dir, locked) {
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    const names = new Set(entries.filter((e) => e.isFile()).map((e) => e.name));
    // A workspace member has no lockfile of its own; the root's covers it.
    const here = locked || ['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'bun.lockb'].some((n) => names.has(n));
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) walk(join(dir, entry.name), here);
      } else if (entry.isFile()) {
        const eco = UNSUPPORTED.get(entry.name);
        const file = join(dir, entry.name);
        if (eco && !seen.has(file)) { seen.add(file); out.push({ file, ecosystem: eco, reason: 'unsupported' }); }
      }
    }
    if (names.has('package.json') && !here) {
      out.push({ file: join(dir, 'package.json'), ecosystem: 'JavaScript (npm)', reason: 'no-lockfile' });
    }
  }
  for (const p of paths) {
    const abs = resolve(root, p);
    try { if (statSync(abs).isDirectory()) walk(abs, false); } catch { /* ignore */ }
  }
  return out;
}

function isRequirementsName(n) {
  return n === 'requirements.txt' || (n.startsWith('requirements-') && n.endsWith('.txt'));
}

function parsePackageLock(content, filePath) {
  try {
    const data = JSON.parse(content);
    const dependencies = [];
    const seen = new Set();

    function add(name, version) {
      if (!name || !version || typeof name !== 'string' || typeof version !== 'string') return;
      const key = `${name}@${version}`;
      if (seen.has(key)) return;
      seen.add(key);
      dependencies.push({
        name,
        version,
        ecosystem: 'npm',
        lockfile: filePath,
      });
    }

    // npm v2 and v3 format: packages map
    if (data.packages && typeof data.packages === 'object') {
      for (const [pkgPath, info] of Object.entries(data.packages)) {
        if (!pkgPath || pkgPath === '') continue; // Skip root project
        if (!info || typeof info !== 'object' || !info.version) continue;
        let pkgName = info.name;
        if (!pkgName) {
          const lastIdx = pkgPath.lastIndexOf('node_modules/');
          if (lastIdx !== -1) {
            pkgName = pkgPath.slice(lastIdx + 'node_modules/'.length);
          } else {
            pkgName = pkgPath;
          }
        }
        add(pkgName, info.version);
      }
    }

    // npm v1 fallback or v2 legacy tree
    if (dependencies.length === 0 && data.dependencies && typeof data.dependencies === 'object') {
      function walkV1(deps) {
        if (!deps || typeof deps !== 'object') return;
        for (const [depName, info] of Object.entries(deps)) {
          if (!info || typeof info !== 'object') continue;
          if (info.version && typeof info.version === 'string') {
            add(depName, info.version);
          }
          if (info.dependencies) {
            walkV1(info.dependencies);
          }
        }
      }
      walkV1(data.dependencies);
    }

    return { dependencies };
  } catch {
    return { dependencies: [] };
  }
}

function parseYarnLock(content, filePath) {
  try {
    const dependencies = [];
    const seen = new Set();
    const lines = content.split('\n');
    let currentNames = [];

    for (const rawLine of lines) {
      const line = rawLine.replace(/\r$/, '');
      if (/^[^\s#].*:$/.test(line)) {
        currentNames = [];
        const header = line.trim().replace(/:$/, '');
        const entries = header.split(',').map((s) => s.trim().replace(/^["']|["']$/g, ''));
        for (const entry of entries) {
          if (!entry || entry.startsWith('__metadata')) continue;
          const atIndex = entry.startsWith('@') ? entry.indexOf('@', 1) : entry.indexOf('@');
          if (atIndex > 0) {
            const name = entry.slice(0, atIndex);
            if (!currentNames.includes(name)) {
              currentNames.push(name);
            }
          }
        }
        continue;
      }

      if (currentNames.length > 0 && /^\s+version[:\s]/.test(line)) {
        const match = line.match(/^\s+version[:\s]\s*"?([^"\s\r\n]+)"?/);
        if (match) {
          const version = match[1];
          for (const name of currentNames) {
            const key = `${name}@${version}`;
            if (!seen.has(key)) {
              seen.add(key);
              dependencies.push({
                name,
                version,
                ecosystem: 'npm',
                lockfile: filePath,
              });
            }
          }
          currentNames = [];
        }
      }
    }
    return { dependencies };
  } catch {
    return { dependencies: [] };
  }
}

function parsePnpmLock(content, filePath) {
  try {
    // pnpm 10+ can write two YAML documents into one file (a config-dependency
    // lockfile, then the project lockfile). A single-document parse throws on
    // that and the file reads as empty, so merge every document.
    const docs = parseAllDocuments(content).map((d) => d.toJS()).filter((d) => d && typeof d === 'object');
    if (docs.length === 0) return { dependencies: [] };
    const data = {
      ...docs[docs.length - 1],
      packages: Object.assign({}, ...docs.map((d) => d.packages || {})),
    };

    const dependencies = [];
    const seen = new Set();

    function add(pkgName, version) {
      if (!pkgName || !version || typeof pkgName !== 'string' || typeof version !== 'string') return;
      const cleanVer = version.split(/[_()]/)[0].trim();
      if (!cleanVer) return;
      const key = `${pkgName}@${cleanVer}`;
      if (seen.has(key)) return;
      seen.add(key);
      dependencies.push({
        name: pkgName,
        version: cleanVer,
        ecosystem: 'npm',
        lockfile: filePath,
      });
    }

    if (data.packages && typeof data.packages === 'object') {
      for (const [key, val] of Object.entries(data.packages)) {
        if (val && typeof val === 'object' && val.name && val.version) {
          add(val.name, String(val.version));
          continue;
        }

        const cleanKey = key.startsWith('/') ? key.slice(1) : key;
        const atIndex = cleanKey.startsWith('@') ? cleanKey.indexOf('@', 1) : cleanKey.indexOf('@');
        if (atIndex > 0) {
          const name = cleanKey.slice(0, atIndex);
          const verPart = cleanKey.slice(atIndex + 1);
          add(name, verPart);
        } else {
          const lastSlash = cleanKey.lastIndexOf('/');
          if (lastSlash > 0) {
            const name = cleanKey.slice(0, lastSlash);
            const verPart = cleanKey.slice(lastSlash + 1);
            add(name, verPart);
          }
        }
      }
    }

    if (dependencies.length === 0) {
      const topDeps = data.dependencies || data.importers?.['.']?.dependencies;
      if (topDeps && typeof topDeps === 'object') {
        for (const [name, val] of Object.entries(topDeps)) {
          const ver = typeof val === 'string' ? val : (val?.version ? String(val.version) : null);
          if (ver) add(name, ver);
        }
      }
    }

    return { dependencies };
  } catch {
    return { dependencies: [] };
  }
}

function parseCargoLock(content, filePath) {
  try {
    const dependencies = [];
    const seen = new Set();
    const blocks = content.split('[[package]]');
    for (let i = 1; i < blocks.length; i++) {
      const block = blocks[i];
      const nameMatch = block.match(/name\s*=\s*["']([^"']+)["']/);
      const verMatch = block.match(/version\s*=\s*["']([^"']+)["']/);
      if (nameMatch && verMatch) {
        const name = nameMatch[1];
        const version = verMatch[1];
        const key = `${name}@${version}`;
        if (!seen.has(key)) {
          seen.add(key);
          dependencies.push({
            name,
            version,
            ecosystem: 'crates.io',
            lockfile: filePath,
          });
        }
      }
    }
    return { dependencies };
  } catch {
    return { dependencies: [] };
  }
}

function parseGoSum(content, filePath) {
  try {
    const dependencies = [];
    const seen = new Set();
    const lines = content.split('\n');
    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line || line.startsWith('//') || line.startsWith('#')) continue;
      const parts = line.split(/\s+/);
      if (parts.length < 2) continue;
      const [mod, ver] = parts;
      if (ver.includes('/go.mod') || mod.includes('/go.mod')) continue;
      const version = ver.startsWith('v') ? ver.slice(1) : ver;
      const key = `${mod}@${version}`;
      if (!seen.has(key)) {
        seen.add(key);
        dependencies.push({
          name: mod,
          version,
          ecosystem: 'Go',
          lockfile: filePath,
        });
      }
    }
    return { dependencies };
  } catch {
    return { dependencies: [] };
  }
}

function parseRequirementsTxt(content, filePath) {
  try {
    const dependencies = [];
    const seen = new Set();
    const lines = content.split('\n');
    for (const rawLine of lines) {
      let line = rawLine.split('#')[0].trim();
      if (!line || line.startsWith('-') || line.startsWith('--')) continue;
      line = line.split(';')[0].trim();
      const match = line.match(/^([A-Za-z0-9_.-]+)\s*={2,3}\s*([A-Za-z0-9_.-]+)/);
      if (match) {
        const name = match[1];
        const version = match[2];
        const key = `${name.toLowerCase()}@${version}`;
        if (!seen.has(key)) {
          seen.add(key);
          dependencies.push({
            name,
            version,
            ecosystem: 'PyPI',
            lockfile: filePath,
          });
        }
      }
    }
    return { dependencies };
  } catch {
    return { dependencies: [] };
  }
}

function parsePoetryLock(content, filePath) {
  try {
    const dependencies = [];
    const seen = new Set();
    const blocks = content.split('[[package]]');
    for (let i = 1; i < blocks.length; i++) {
      const block = blocks[i];
      const nameMatch = block.match(/name\s*=\s*["']([^"']+)["']/);
      const verMatch = block.match(/version\s*=\s*["']([^"']+)["']/);
      if (nameMatch && verMatch) {
        const name = nameMatch[1];
        const version = verMatch[1];
        const key = `${name.toLowerCase()}@${version}`;
        if (!seen.has(key)) {
          seen.add(key);
          dependencies.push({
            name,
            version,
            ecosystem: 'PyPI',
            lockfile: filePath,
          });
        }
      }
    }
    return { dependencies };
  } catch {
    return { dependencies: [] };
  }
}

function stripJsonc(text) {
  // Remove // and /* */ comments and trailing commas outside string literals.
  let out = '';
  let inStr = false;
  let escaped = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    const next = text[i + 1];
    if (inStr) {
      out += ch;
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') {
      inStr = true;
      out += ch;
      continue;
    }
    if (ch === '/' && next === '/') {
      while (i < text.length && text[i] !== '\n') i++;
      if (i < text.length) out += '\n';
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) i++;
      i++;
      continue;
    }
    out += ch;
  }
  // Strip trailing commas before } or ] outside strings.
  let clean = '';
  inStr = false;
  escaped = false;
  for (let i = 0; i < out.length; i++) {
    const ch = out[i];
    if (inStr) {
      clean += ch;
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') {
      inStr = true;
      clean += ch;
      continue;
    }
    if (ch === ',') {
      let j = i + 1;
      while (j < out.length && /\s/.test(out[j])) j++;
      if (out[j] === '}' || out[j] === ']') continue;
    }
    clean += ch;
  }
  return clean;
}

function parseBunLock(content, filePath) {
  try {
    const data = JSON.parse(stripJsonc(content));
    const dependencies = [];
    const seen = new Set();
    const pkgs = data?.packages;
    if (pkgs && typeof pkgs === 'object') {
      for (const [, entry] of Object.entries(pkgs)) {
        const spec = Array.isArray(entry) ? entry[0] : (typeof entry === 'string' ? entry : null);
        if (!spec || typeof spec !== 'string') continue;
        // Skip workspace:, link:, file:, git+ entries without registry version
        if (/@(?:workspace|link|file|portal):/i.test(spec)) continue;
        const at = spec.startsWith('@') ? spec.indexOf('@', 1) : spec.indexOf('@');
        if (at < 1) continue;
        const name = spec.slice(0, at);
        const version = spec.slice(at + 1);
        if (!name || !version || /^(?:git\+|https?:|ssh:|workspace:|file:|link:)/i.test(version)) continue;
        const key = `${name}@${version}`;
        if (seen.has(key)) continue;
        seen.add(key);
        dependencies.push({ name, version, ecosystem: 'npm', lockfile: filePath });
      }
    }
    return { dependencies };
  } catch {
    return { dependencies: [] };
  }
}

function parseUvLock(content, filePath) {
  try {
    const dependencies = [];
    const seen = new Set();
    const blocks = content.split('[[package]]');
    for (let i = 1; i < blocks.length; i++) {
      const block = blocks[i];
      // Skip local virtual workspace root entries.
      if (/source\s*=\s*\{\s*(?:virtual|editable)\s*=/.test(block)) continue;
      const nameMatch = block.match(/^\s*name\s*=\s*["']([^"']+)["']/m);
      const verMatch = block.match(/^\s*version\s*=\s*["']([^"']+)["']/m);
      if (nameMatch && verMatch) {
        const name = nameMatch[1];
        const version = verMatch[1];
        const key = `${name.toLowerCase()}@${version}`;
        if (!seen.has(key)) {
          seen.add(key);
          dependencies.push({ name, version, ecosystem: 'PyPI', lockfile: filePath });
        }
      }
    }
    return { dependencies };
  } catch {
    return { dependencies: [] };
  }
}

function parsePipfileLock(content, filePath) {
  try {
    const data = JSON.parse(content);
    const dependencies = [];
    const seen = new Set();
    const sections = [
      [data?.default, 'prod'],
      [data?.develop, 'dev'],
    ];
    for (const [section, scope] of sections) {
      if (!section || typeof section !== 'object') continue;
      for (const [name, info] of Object.entries(section)) {
        const rawVer = typeof info === 'string' ? info : info?.version;
        if (!rawVer || typeof rawVer !== 'string') continue;
        const version = rawVer.replace(/^[=<>!~]+/, '').trim();
        if (!version || version === '*') continue;
        const key = `${name.toLowerCase()}@${version}`;
        if (seen.has(key)) continue;
        seen.add(key);
        dependencies.push({ name, version, ecosystem: 'PyPI', lockfile: filePath, scope });
      }
    }
    return { dependencies };
  } catch {
    return { dependencies: [] };
  }
}

function parseComposerLock(content, filePath) {
  try {
    const data = JSON.parse(content);
    const dependencies = [];
    const seen = new Set();
    const sections = [
      [data?.packages, 'prod'],
      [data?.['packages-dev'], 'dev'],
    ];
    for (const [list, scope] of sections) {
      if (!Array.isArray(list)) continue;
      for (const pkg of list) {
        if (!pkg?.name || !pkg?.version) continue;
        const raw = String(pkg.version).trim();
        if (/^dev-/i.test(raw)) continue;
        const version = /^v\d/.test(raw) ? raw.slice(1) : raw;
        const key = `${pkg.name.toLowerCase()}@${version}`;
        if (seen.has(key)) continue;
        seen.add(key);
        dependencies.push({ name: pkg.name, version, ecosystem: 'Packagist', lockfile: filePath, scope });
      }
    }
    return { dependencies };
  } catch {
    return { dependencies: [] };
  }
}

function parseGemfileLock(content, filePath) {
  try {
    const dependencies = [];
    const seen = new Set();
    const lines = content.split('\n');
    let inGem = false;
    let inSpecs = false;
    for (const rawLine of lines) {
      const line = rawLine.replace(/\r$/, '');
      if (/^[A-Z][A-Z0-9_]*$/.test(line)) {
        inGem = line === 'GEM';
        inSpecs = false;
        continue;
      }
      if (!inGem) continue;
      if (/^  specs:\s*$/.test(line)) {
        inSpecs = true;
        continue;
      }
      if (inSpecs && /^  \S/.test(line)) {
        inSpecs = false;
        continue;
      }
      if (!inSpecs) continue;
      const m = line.match(/^    ([A-Za-z0-9_.-]+)\s+\(([^)\s]+)\)\s*$/);
      if (!m) continue;
      const name = m[1];
      const version = m[2].replace(/-(?:x86(?:_64)?|arm64|aarch64|java|ruby|mingw\w*|mswin\w*|darwin\w*|linux\w*)(?:-[\w.]+)?$/i, '');
      const key = `${name}@${version}`;
      if (seen.has(key)) continue;
      seen.add(key);
      dependencies.push({ name, version, ecosystem: 'RubyGems', lockfile: filePath });
    }
    return { dependencies };
  } catch {
    return { dependencies: [] };
  }
}

function xmlTag(block, tag) {
  const m = block.match(new RegExp(`<${tag}>\\s*([^<]+?)\\s*</${tag}>`));
  return m ? m[1].trim() : null;
}

function parsePomXml(content, filePath) {
  try {
    // Strip XML comments to avoid matching commented-out dependencies.
    const xml = content.replace(/<!--[\s\S]*?-->/g, '');
    const props = new Map();
    const propsBlock = xml.match(/<properties>([\s\S]*?)<\/properties>/);
    if (propsBlock) {
      for (const m of propsBlock[1].matchAll(/<([A-Za-z0-9_.-]+)>\s*([^<]+?)\s*<\/\1>/g)) {
        props.set(m[1], m[2].trim());
      }
    }
    const projectVerMatch = xml.match(/<\/parent>[\s\S]*?<version>\s*([^<]+?)\s*<\/version>/);
    if (projectVerMatch && !projectVerMatch[1].includes('$')) {
      props.set('project.version', projectVerMatch[1].trim());
    }
    const resolveProp = (v) => {
      if (!v) return null;
      const out = v.replace(/\$\{([^}]+)\}/g, (_, k) => props.get(k) ?? `\${${k}}`);
      return out.includes('${') ? null : out;
    };

    const dependencies = [];
    const seen = new Set();
    for (const m of xml.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
      const block = m[1];
      const groupId = resolveProp(xmlTag(block, 'groupId'));
      const artifactId = resolveProp(xmlTag(block, 'artifactId'));
      const version = resolveProp(xmlTag(block, 'version'));
      if (!groupId || !artifactId || !version) continue;
      const scopeRaw = (xmlTag(block, 'scope') || 'compile').toLowerCase();
      const scope = scopeRaw === 'test' ? 'dev' : 'prod';
      const name = `${groupId}:${artifactId}`;
      const key = `${name}@${version}`;
      if (seen.has(key)) continue;
      seen.add(key);
      dependencies.push({ name, version, ecosystem: 'Maven', lockfile: filePath, direct: true, scope });
    }
    return { dependencies };
  } catch {
    return { dependencies: [] };
  }
}

function parseGradleLockfile(content, filePath) {
  try {
    const dependencies = [];
    const seen = new Set();
    for (const rawLine of content.split('\n')) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#') || line.startsWith('empty=')) continue;
      const eq = line.indexOf('=');
      if (eq === -1) continue;
      const coord = line.slice(0, eq).trim();
      const configs = line.slice(eq + 1).split(',').map((c) => c.trim()).filter(Boolean);
      const parts = coord.split(':');
      if (parts.length < 3) continue;
      const [groupId, artifactId, version] = parts;
      if (!groupId || !artifactId || !version) continue;
      const name = `${groupId}:${artifactId}`;
      const key = `${name}@${version}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const isDev = configs.length > 0 && configs.every((c) => /test/i.test(c));
      dependencies.push({ name, version, ecosystem: 'Maven', lockfile: filePath, scope: isDev ? 'dev' : 'prod' });
    }
    return { dependencies };
  } catch {
    return { dependencies: [] };
  }
}

function parseGradleBuild(content, filePath) {
  try {
    const dependencies = [];
    const seen = new Set();
    const re = /\b(implementation|api|compileOnly|runtimeOnly|testImplementation|testCompileOnly|testRuntimeOnly|androidTestImplementation|classpath)\s*\(?\s*(["'])([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):([^"'$\s{}]+)\2/g;
    for (const rawLine of content.split('\n')) {
      const line = rawLine.replace(/\/\/.*$/, '');
      re.lastIndex = 0;
      let m;
      while ((m = re.exec(line)) !== null) {
        const cfg = m[1];
        const groupId = m[3];
        const artifactId = m[4];
        const version = m[5];
        if (!version || version === '+') continue;
        const name = `${groupId}:${artifactId}`;
        const key = `${name}@${version}`;
        if (seen.has(key)) continue;
        seen.add(key);
        const scope = /test/i.test(cfg) ? 'dev' : 'prod';
        dependencies.push({ name, version, ecosystem: 'Maven', lockfile: filePath, direct: true, scope });
      }
    }
    return { dependencies };
  } catch {
    return { dependencies: [] };
  }
}

function parseNugetPackagesLock(content, filePath) {
  try {
    const data = JSON.parse(content);
    const dependencies = [];
    const seen = new Set();
    const frameworks = data?.dependencies;
    if (frameworks && typeof frameworks === 'object') {
      for (const pkgs of Object.values(frameworks)) {
        if (!pkgs || typeof pkgs !== 'object') continue;
        for (const [name, info] of Object.entries(pkgs)) {
          if (!info || typeof info !== 'object') continue;
          const version = info.resolved;
          if (!version || typeof version !== 'string') continue;
          if (info.type === 'Project') continue;
          const key = `${name.toLowerCase()}@${version}`;
          if (seen.has(key)) continue;
          seen.add(key);
          const direct = info.type === 'Direct' ? true : info.type === 'Transitive' ? false : undefined;
          const entry = { name, version, ecosystem: 'NuGet', lockfile: filePath };
          if (direct !== undefined) entry.direct = direct;
          dependencies.push(entry);
        }
      }
    }
    return { dependencies };
  } catch {
    return { dependencies: [] };
  }
}

/**
 * Parses a lockfile content string or file at filePath and extracts dependencies.
 * Fails open on corrupt syntax, returning { dependencies: [] }.
 */
export function parseLockfile(filePath, content) {
  if (content === undefined || content === null) {
    try {
      content = readFileSync(filePath, 'utf8');
    } catch {
      return { dependencies: [] };
    }
  }

  const name = basename(filePath);
  if (name === 'package-lock.json') return parsePackageLock(content, filePath);
  if (name === 'yarn.lock') return parseYarnLock(content, filePath);
  if (name === 'pnpm-lock.yaml') return parsePnpmLock(content, filePath);
  if (name === 'bun.lock') return parseBunLock(content, filePath);
  if (name === 'Cargo.lock') return parseCargoLock(content, filePath);
  if (name === 'go.sum') return parseGoSum(content, filePath);
  if (isRequirementsName(name)) return parseRequirementsTxt(content, filePath);
  if (name === 'poetry.lock') return parsePoetryLock(content, filePath);
  if (name === 'uv.lock') return parseUvLock(content, filePath);
  if (name === 'Pipfile.lock') return parsePipfileLock(content, filePath);
  if (name === 'composer.lock') return parseComposerLock(content, filePath);
  if (name === 'Gemfile.lock') return parseGemfileLock(content, filePath);
  if (name === 'pom.xml') return parsePomXml(content, filePath);
  if (name === 'gradle.lockfile') return parseGradleLockfile(content, filePath);
  if (name === 'build.gradle' || name === 'build.gradle.kts') return parseGradleBuild(content, filePath);
  if (name === 'packages.lock.json') return parseNugetPackagesLock(content, filePath);

  return { dependencies: [] };
}
