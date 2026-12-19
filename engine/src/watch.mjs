// `airtight watch`: one repeatable run that answers "which of our dependencies
// have known vulnerabilities, which should we update first, and what changed
// since the last run".
//
// It is a function of (inventory, advisory data, last state), so scheduling it
// is somebody else's job: cron, CI, an agent. Everything it produces is in the
// report. Nothing is sent anywhere.
//
// What it does not know is stated in the report rather than implied away:
// reachability is `unknown`, exposure is whatever the caller declared, and any
// package whose lookup failed is listed as NOT CHECKED.

import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, relative, resolve } from 'node:path';
import { detectLockfilesIn, detectUncovered, parseLockfile } from './lockfile.mjs';
import { lookupAdvisories, DEFAULT_TIMEOUT_MS, DEFAULT_MAX_AGE_MS } from './osv.mjs';
import { enrichCves } from './enrich.mjs';
import { extractComponents, componentsFromDependencies } from './components.mjs';
import { deriveExposure } from './exposure.mjs';
import { lookupEol, classifyLifecycle } from './eol.mjs';
import { buildImportIndex, classifyReachability } from './reachability.mjs';
import { scanPins } from './pin-watch.mjs';
import { maxVersion } from './version.mjs';
import { SLA_DAYS } from './findings.mjs';

export const WATCH_SCHEMA = 'airtight.watch/1';
export const DEFAULT_STATE_PATH = '.airtight/watch-state.json';

const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3 };
const SEV_BASE = { critical: 100, high: 70, medium: 40, low: 10 };
const DAY_MS = 24 * 60 * 60 * 1000;

/** What this tool does not look at, stated every time. */
export const NOT_COVERED = [
  'CVEs in container base images and OS packages: image and service versions are checked for end-of-life and patch lag only, not matched to CVEs',
  'CVEs in managed services (RDS/Aurora, OpenSearch, EKS): lifecycle only; the provider patches the service itself',
  'Terraform provider/module and GitHub Actions CVEs: checked for version/SHA pinning and .terraform.lock.hcl hygiene only, not matched to CVEs',
  'Helm chart contents, CDK and CloudFormation-generated infrastructure, and images whose name this tool does not map to an end-of-life product',
  'Reachability: import-level presence only (imported-prod, imported-test-only, transitive-only, not-imported, or unknown); no call-graph analysis is performed',
  'Live exposure: exposure comes from infrastructure files in the repo (or --exposure, or .airtight/assets.json), at repo level, and is never checked against what is actually reachable now',
];

// ------------------------------------------------------------------ inputs

const ECO = new Map([
  ['npm', 'npm'], ['pypi', 'PyPI'], ['pip', 'PyPI'],
  ['cargo', 'crates.io'], ['crates.io', 'crates.io'], ['crates', 'crates.io'],
  ['go', 'Go'], ['golang', 'Go'],
  ['composer', 'Packagist'], ['packagist', 'Packagist'],
  ['gem', 'RubyGems'], ['rubygems', 'RubyGems'], ['ruby', 'RubyGems'],
  ['maven', 'Maven'],
  ['nuget', 'NuGet'],
]);

/**
 * "npm:lodash@4.17.15", "PyPI:requests@2.31.0", "pkg:npm/%40scope/name@1.2.3".
 * Returns { name, version, ecosystem } or null.
 */
export function parseComponent(spec) {
  const text = String(spec || '').trim();
  let ecoRaw;
  let rest;
  const purl = text.match(/^pkg:([a-z.]+)\/(.+)$/i);
  if (purl) {
    ecoRaw = purl[1];
    rest = decodeURIComponent(purl[2].split(/[?#]/)[0]);
  } else {
    const i = text.indexOf(':');
    if (i < 1) return null;
    ecoRaw = text.slice(0, i);
    rest = text.slice(i + 1);
  }
  const ecosystem = ECO.get(ecoRaw.toLowerCase());
  const at = rest.lastIndexOf('@');
  if (!ecosystem || at < 1) return null;
  const name = rest.slice(0, at);
  const version = rest.slice(at + 1);
  if (!name || !version) return null;
  return { name, version, ecosystem };
}

/** Components of a CycloneDX SBOM (airtight sbom, syft, trivy and others). */
export function componentsFromSbom(text) {
  const doc = JSON.parse(text);
  const out = [];
  for (const c of Array.isArray(doc?.components) ? doc.components : []) {
    const parsed = c?.purl ? parseComponent(c.purl) : null;
    if (parsed) out.push(parsed);
  }
  return out;
}

function readJson(file) {
  try { return JSON.parse(readFileSync(file, 'utf8')); } catch { return null; }
}

/** Direct/dev tagging. Only claimed where the manifest says so; else left unknown. */
function tagDependencies(lockfile, deps) {
  const name = basename(lockfile);
  if (deps.length && deps[0].ecosystem === 'npm' && name !== 'requirements.txt') {
    const pkg = readJson(join(dirname(lockfile), 'package.json'));
    if (!pkg) return deps;
    const prod = new Set([
      ...Object.keys(pkg.dependencies || {}),
      ...Object.keys(pkg.optionalDependencies || {}),
      ...Object.keys(pkg.peerDependencies || {}),
    ]);
    const dev = new Set(Object.keys(pkg.devDependencies || {}));
    return deps.map((d) => {
      if (prod.has(d.name)) return { ...d, direct: true, scope: 'prod' };
      if (dev.has(d.name)) return { ...d, direct: true, scope: 'dev' };
      return { ...d, direct: false, scope: 'unknown' };
    });
  }
  if (name.startsWith('requirements')) {
    const scope = /dev|test/i.test(name) ? 'dev' : 'prod';
    return deps.map((d) => ({ ...d, direct: true, scope }));
  }
  return deps;
}

function normalizeExposure(v) {
  const s = String(v || '').toLowerCase();
  if (['internet', 'internet-facing', 'public', 'external'].includes(s)) return 'internet-facing';
  if (['internal', 'private'].includes(s)) return 'internal';
  return 'unknown';
}

function labelFor(path, root, taken) {
  const abs = resolve(root, path);
  let label = basename(abs) || 'root';
  if (taken.has(label)) label = relative(root, abs) || label;
  taken.add(label);
  return label;
}

/**
 * Build the inventory: one target per path (a repo or a directory), plus one
 * synthetic "components" target for components given by hand or by SBOM.
 */
export function buildInventory({ paths = [], components = [], sboms = [], root = process.cwd() }) {
  const targets = [];
  const taken = new Set();
  const warnings = [];

  for (const p of paths) {
    const abs = resolve(root, p);
    if (!existsSync(abs)) {
      warnings.push(`path not found: ${p}`);
      continue;
    }
    const lockfiles = detectLockfilesIn([abs], root);
    const deps = [];
    const emptyLockfiles = [];
    for (const lf of lockfiles) {
      let parsed;
      try {
        parsed = parseLockfile(lf, readFileSync(lf, 'utf8'));
      } catch (err) {
        warnings.push(`could not read ${relative(root, lf)}: ${err.message}`);
        continue;
      }
      const got = parsed?.dependencies || [];
      if (got.length === 0) {
        // A lockfile that yields nothing is a coverage hole, not a clean result.
        emptyLockfiles.push({ file: relative(abs, lf).replace(/\\/g, '/'), ecosystem: basename(lf), reason: 'unparsed' });
      }
      deps.push(...tagDependencies(lf, got));
    }
    targets.push({
      label: labelFor(p, root, taken),
      path: relative(root, abs) || '.',
      abs,
      lockfiles: lockfiles.map((f) => relative(abs, f).replace(/\\/g, '/') || basename(f)),
      deps,
      uncovered: [
        ...detectUncovered([abs], root).map((u) => ({ ...u, file: relative(abs, u.file).replace(/\\/g, '/') })),
        ...emptyLockfiles,
      ],
    });
  }

  const manual = [];
  for (const spec of components) {
    const c = parseComponent(spec);
    if (c) manual.push({ ...c, lockfile: 'components' });
    else warnings.push(`could not parse component "${spec}" (expected ecosystem:name@version, e.g. npm:lodash@4.17.15)`);
  }
  for (const file of sboms) {
    try {
      for (const c of componentsFromSbom(readFileSync(resolve(root, file), 'utf8'))) {
        manual.push({ ...c, lockfile: `sbom:${basename(file)}` });
      }
    } catch (err) {
      warnings.push(`could not read SBOM ${file}: ${err.message}`);
    }
  }
  if (manual.length > 0) {
    targets.push({
      label: 'components', path: '(declared)', abs: root,
      lockfiles: [...new Set(manual.map((m) => m.lockfile))], deps: manual, uncovered: [],
    });
  }
  return { targets, warnings };
}

// ------------------------------------------------------------------ ranking

/**
 * Due-in days and the reasons behind them. Severity sets the default clock
 * (findings.mjs SLA_DAYS); known exploitation, likelihood and exposure shorten
 * it; a dev-only dependency lengthens it, but never past a KEV listing.
 */
export function slaFor(severity, { kev, epss, exposure, scope }) {
  const reasons = [];
  let days = SLA_DAYS[severity] ?? 90;
  const cap = (d) => { days = Math.min(days, d); };

  if (kev) { cap(2); reasons.push('listed in CISA KEV: exploited in the wild'); }
  if (severity === 'critical' && exposure === 'internet-facing') {
    cap(2); reasons.push('critical severity on an internet-facing service');
  } else if (severity === 'high' && exposure === 'internet-facing') {
    cap(7); reasons.push('high severity on an internet-facing service');
  }
  if (epss >= 0.5 && (severity === 'critical' || severity === 'high')) {
    cap(7); reasons.push(`EPSS ${(epss * 100).toFixed(0)}%: likely to be exploited`);
  } else if (epss >= 0.1 && (severity === 'critical' || severity === 'high' || severity === 'medium')) {
    cap(severity === 'medium' ? 30 : 7); reasons.push(`EPSS ${(epss * 100).toFixed(0)}%: elevated exploit likelihood`);
  }
  if (scope === 'dev' && !kev && days < 30) {
    days = 30; reasons.push('dev-only dependency: not shipped to production');
  }
  if (reasons.length === 0) reasons.push(`${severity} severity`);
  return { days, reasons };
}

export function bandOf(days) {
  if (days <= 2) return 'now';
  if (days <= 7) return 'soon';
  if (days <= 30) return 'planned';
  return 'backlog';
}

function scoreOf(severity, { kev, epss, exposure, scope }) {
  let s = SEV_BASE[severity] ?? 40;
  if (kev) s *= 2;
  s *= exposure === 'internet-facing' ? 1.5 : exposure === 'internal' ? 0.8 : 1;
  if (scope === 'dev') s *= 0.5;
  s += (epss || 0) * 50;
  return Math.round(s * 10) / 10;
}

const dateOnly = (ms) => new Date(ms).toISOString().slice(0, 10);

// ------------------------------------------------------------------ state

export function loadState(file) {
  try {
    if (file && existsSync(file)) {
      const d = JSON.parse(readFileSync(file, 'utf8'));
      if (d && d.targets && typeof d.targets === 'object') return d;
    }
  } catch { /* an unreadable state file means "first run", loudly in the report */ }
  return null;
}

function saveState(file, state) {
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, `${JSON.stringify(state, null, 2)}\n`, 'utf8');
}

// ------------------------------------------------------------------ the run

function lifecycleHints(item) {
  const { name } = item.package;
  const to = item.upgradeTo;
  if (!to) return [`Move ${name} to a supported release line.`];
  if (item.state === 'behind-patch') return [`Bump ${name} to ${to}: newer patches of the same line exist.`];
  if (name === 'amazon-eks') return [`Upgrade the control plane one minor version at a time up to ${to} (\`cluster_version\`), then node groups and add-ons. Rehearse on a non-production cluster first.`];
  if (/^amazon-(rds|aurora)/.test(name)) return [`Plan an upgrade to ${to}: snapshot, test on a restored copy, then set \`engine_version\`. Check extension compatibility.`];
  if (/^amazon-(opensearch|elasticsearch)/.test(name)) return [`Upgrade the domain to ${to} (blue/green). Check index, plugin and client-library compatibility first.`];
  if (name === 'nodejs') return [`Move to Node ${to} (pick the LTS line). Update the Dockerfile, \`.nvmrc\`, \`engines\` and any Lambda runtime together.`];
  return [`Upgrade ${name} to ${to}.`];
}

function hintsFor(item) {
  if (item.kind === 'lifecycle') return lifecycleHints(item);
  const { ecosystem, name } = item.package;
  const to = item.upgradeTo;
  const steps = [];
  if (!to) {
    steps.push('No fixed version is published. Replace the package, apply a compensating control, or waive with a reason and an expiry.');
    return steps;
  }
  if (ecosystem === 'npm') {
    if (item.direct === false) {
      steps.push(`Transitive: find the parent with \`npm ls ${name}\`, then update it. As a stopgap pin it with \`"overrides": { "${name}": "${to}" }\`.`);
    } else {
      steps.push(`\`npm install ${item.scope === 'dev' ? '-D ' : ''}${name}@${to}\``);
    }
  } else if (ecosystem === 'PyPI') {
    steps.push(`\`pip install "${name}>=${to}"\`, then update the pin in your requirements or lock file.`);
  } else if (ecosystem === 'crates.io') {
    steps.push(`\`cargo update -p ${name} --precise ${to}\` (or raise the version in Cargo.toml).`);
  } else if (ecosystem === 'Go') {
    steps.push(`\`go get ${name}@${/^v/.test(to) ? to : `v${to}`}\` then \`go mod tidy\`.`);
  } else if (ecosystem === 'Packagist') {
    steps.push(`\`composer require ${item.scope === 'dev' ? '--dev ' : ''}${name}:${to}\` (or update the parent package).`);
  } else if (ecosystem === 'RubyGems') {
    steps.push(`\`bundle update ${name}\` (targeting >= ${to}).`);
  } else if (ecosystem === 'Maven') {
    steps.push(`Bump \`${name}\` to \`${to}\` in \`pom.xml\` / \`build.gradle\` and refresh the lockfile.`);
  } else if (ecosystem === 'NuGet') {
    steps.push(`\`dotnet add package ${name} --version ${to}\` (or update the parent package).`);
  } else {
    steps.push(`Upgrade ${name} to ${to}.`);
  }
  return steps;
}

/**
 * @param {object} opts
 *   paths, components, sboms, root
 *   exposure            'internet-facing' | 'internal' | 'unknown'
 *   offline, maxAgeMs, timeoutMs, enrich (default true)
 *   statePath           where the previous run lives; null disables state
 *   writeState          default true
 *   isSuppressed        (finding) => boolean, from .airtight/config.json
 *   cacheDir, fetchImpl, now
 */
export async function runWatch(opts = {}) {
  const root = opts.root || process.cwd();
  const nowMs = (opts.now || Date.now)();
  // Exposure: an explicit --exposure applies to everything and is never second-
  // guessed. Otherwise each target is derived from its own infrastructure files,
  // and a target with no evidence stays `unknown` (never `internal`).
  const explicitExposure = opts.exposure !== undefined && opts.exposure !== null && opts.exposure !== '';
  const maxAgeMs = opts.maxAgeMs ?? DEFAULT_MAX_AGE_MS;
  const cacheDir = opts.cacheDir || join(root, '.airtight', 'cache');

  const { targets, warnings } = buildInventory({
    paths: opts.paths || [], components: opts.components || [], sboms: opts.sboms || [], root,
  });

  const exposureOf = new Map();
  for (const t of targets) {
    if (explicitExposure) {
      exposureOf.set(t.label, { level: normalizeExposure(opts.exposure), source: 'flag', evidence: [], evidenceCount: 0, ignored: [] });
    } else if (opts.deriveExposure !== false && t.path !== '(declared)') {
      exposureOf.set(t.label, deriveExposure(t.abs));
    } else {
      exposureOf.set(t.label, { level: 'unknown', source: 'none', evidence: [], evidenceCount: 0, ignored: [] });
    }
  }
  const exposureLevel = (label) => exposureOf.get(label).level;
  const exposure = explicitExposure ? normalizeExposure(opts.exposure) : 'derived';

  // Declared runtimes, images and managed services, from the repo's own files.
  const inventoryOn = opts.inventory !== false;
  const infra = new Map();
  if (inventoryOn) {
    for (const t of targets) {
      if (t.label === 'components') continue;
      const inf = extractComponents(t.abs);
      inf.components.push(...componentsFromDependencies(t.deps, (f) => relative(t.abs, f).replace(/\\/g, '/')));
      infra.set(t.label, inf);
    }
  }

  // Lightweight import-level reachability per target (never claims call-graph proof).
  const reachabilityOn = opts.reachability !== false;
  const importIndexes = new Map();
  if (reachabilityOn) {
    for (const t of targets) {
      if (t.path === '(declared)') continue;
      importIndexes.set(t.label, buildImportIndex(t.abs));
    }
  }

  // Supply-chain pin hygiene (Terraform providers/modules and GitHub Actions).
  const pinsOn = opts.pins !== false;
  const pinFindings = [];
  const pinCoverage = { enabled: pinsOn, providers: 0, modules: 0, actions: 0, issues: 0 };
  if (pinsOn) {
    for (const t of targets) {
      if (t.path === '(declared)') continue;
      const res = scanPins(t.abs);
      pinCoverage.providers += res.coverage.providers;
      pinCoverage.modules += res.coverage.modules;
      pinCoverage.actions += res.coverage.actions;
      pinCoverage.issues += res.coverage.issues;
      for (const pf of res.findings) pinFindings.push({ target: t.label, ...pf });
    }
  }
  const products = [...infra.values()].flatMap((i) => i.components.map((c) => c.product));
  const eol = inventoryOn && products.length
    ? await lookupEol(products, {
      cacheDir, offline: opts.offline, timeoutMs: opts.timeoutMs ?? DEFAULT_TIMEOUT_MS,
      fetchImpl: opts.fetchImpl, now: opts.now,
    })
    : { cycles: new Map(), status: { complete: true, unavailable: [], unknownProducts: [], errors: [], oldestFetchedAt: null } };

  const statePath = opts.statePath === null ? null : resolve(root, opts.statePath || DEFAULT_STATE_PATH);
  const prevState = statePath ? loadState(statePath) : null;
  const firstRun = !prevState;

  // 1. advisories per target
  const raw = [];
  const targetReports = [];
  let suppressed = 0;
  for (const t of targets) {
    const { advisories, coverage } = await lookupAdvisories(t.deps, {
      cacheDir, offline: opts.offline, timeoutMs: opts.timeoutMs ?? DEFAULT_TIMEOUT_MS,
      maxAgeMs, fetchImpl: opts.fetchImpl, now: opts.now,
    });
    for (const adv of advisories) {
      if (opts.isSuppressed && opts.isSuppressed(adv)) { suppressed += 1; continue; }
      raw.push({ target: t, adv });
    }
    const lifecycle = { found: 0, checked: 0, unresolved: [], unmapped: [], tfPins: 0 };
    const inf = infra.get(t.label);
    if (inf) {
      lifecycle.found = inf.components.length;
      lifecycle.unmapped = inf.unmapped;
      lifecycle.tfPins = inf.tfPins;
      lifecycle.unresolved = [...inf.unresolved];
      for (const c of inf.components) {
        const cycles = eol.cycles.get(c.product);
        if (!cycles) {
          lifecycle.unresolved.push({ file: c.file, line: c.line, what: `${c.label} (${c.product} ${c.version})`,
            reason: eol.status.unknownProducts.includes(c.product) ? `no end-of-life data for ${c.product}` : 'end-of-life data unavailable' });
          continue;
        }
        const r = classifyLifecycle(c.product, c.version, cycles, nowMs);
        if (r?.unknownCycle) {
          lifecycle.unresolved.push({ file: c.file, line: c.line, what: `${c.label} (${c.product} ${c.version})`, reason: `version matches no known ${c.product} release line` });
          continue;
        }
        lifecycle.checked += 1;
        if (!r) continue;
        // A library's minor releases are not security patches; only its support
        // status is a lifecycle fact.
        if (c.fromPackage && r.state === 'behind-patch') continue;
        const adv = {
          kind: 'lifecycle', product: c.product, state: r.state,
          advisory: `lifecycle:${c.product}-${r.cycle}`, cve: null, aliases: [],
          message: r.summary, why: r.details, severity: r.severity, cwe: null,
          package: { name: c.product, version: c.version, ecosystem: 'component' },
          fix: r.target, file: `${c.file}:${c.line}`, targetRelative: true, scope: 'prod',
          references: [`https://endoflife.date/${c.product}`], published: null, reasonText: r.summary,
        };
        if (opts.isSuppressed && opts.isSuppressed({ ...adv, rule: `lifecycle/${c.product}`, line: c.line, file: c.file })) { suppressed += 1; continue; }
        raw.push({ target: t, adv });
      }
    }
    targetReports.push({
      label: t.label, path: t.path, lockfiles: t.lockfiles,
      packages: coverage.total, coverage, uncovered: t.uncovered, lifecycle,
      exposure: exposureOf.get(t.label),
    });
  }

  // 2. exploitability enrichment (CVE ids only leave the machine)
  const cves = raw.map((r) => r.adv.cve).filter(Boolean);
  const enrichment = opts.enrich === false
    ? { kev: new Map(), epss: new Map(), status: { kev: 'skipped', epss: 'skipped', kevFetchedAt: null, errors: [] } }
    : await enrichCves(cves, {
      cacheDir, offline: opts.offline, timeoutMs: opts.timeoutMs ?? DEFAULT_TIMEOUT_MS,
      fetchImpl: opts.fetchImpl, now: opts.now,
    });

  // 3. rank each advisory and diff against the last run
  const firstSeenMs = new Map();
  // One item per (target, package version, advisory). The same advisory found
  // in several lockfiles, or the same end-of-life version declared in several
  // files, is one thing to fix with several places to look.
  const merged = new Map();
  for (const { target, adv } of raw) {
    const lockRel = adv.targetRelative || adv.file.startsWith('components') || adv.file.startsWith('sbom:')
      ? adv.file
      : relative(target.abs, resolve(process.cwd(), adv.file)).replace(/\\/g, '/') || adv.file;
    const key = `${target.label}|${adv.package.ecosystem}:${adv.package.name}@${adv.package.version}|${adv.advisory}`;
    if (!merged.has(key)) merged.set(key, { target, adv, key, locations: new Set() });
    merged.get(key).locations.add(lockRel);
  }

  const items = [...merged.values()].map(({ target, adv, key, locations }) => {
    const lockRel = [...locations].sort()[0];
    const kevEntry = adv.cve ? enrichment.kev.get(adv.cve) : null;
    const ep = adv.cve ? enrichment.epss.get(adv.cve) : null;
    const signals = {
      kev: Boolean(kevEntry), epss: ep ? ep.score : null,
      exposure: exposureLevel(target.label), scope: adv.scope || 'unknown',
    };
    const { days, reasons } = slaFor(adv.severity, { ...signals, epss: signals.epss ?? 0 });
    if (adv.reasonText) reasons.push(adv.reasonText);
    const prev = prevState?.targets?.[target.label]?.advisories?.[key];
    const firstSeen = prev?.firstSeen ?? nowMs;
    firstSeenMs.set(key, firstSeen);
    const dueMs = firstSeen + days * DAY_MS;

    let status = 'known';
    const worsened = [];
    if (!prev) status = 'new';
    else {
      if (SEV_RANK[adv.severity] < SEV_RANK[prev.severity]) worsened.push(`severity ${prev.severity} -> ${adv.severity}`);
      if (signals.kev && !prev.kev) worsened.push('added to CISA KEV');
      if (adv.fix && !prev.fixedIn) worsened.push(`fix became available (${adv.fix})`);
      if (signals.exposure === 'internet-facing' && prev.exposure && prev.exposure !== 'internet-facing') worsened.push('target became internet-facing');
      if (worsened.length) status = 'worsened';
    }

    const isLifecycle = adv.kind === 'lifecycle';
    const reach = isLifecycle
      ? { status: 'n/a', evidence: null, note: null }
      : reachabilityOn
        ? classifyReachability(importIndexes.get(target.label), {
          ecosystem: adv.package.ecosystem,
          name: adv.package.name,
          direct: adv.direct ?? null,
        })
        : { status: 'unknown', evidence: null, note: 'import-level reachability skipped (--no-reachability)' };

    const exposureWindowDays = Math.max(0, Math.floor((nowMs - firstSeen) / DAY_MS));
    const overdue = nowMs > dueMs;
    const forensicTriageRequired = Boolean(signals.kev && (overdue || signals.exposure === 'internet-facing'));

    return {
      key, kind: adv.kind || 'advisory', product: adv.product || null, state: adv.state || null,
      target: target.label, advisory: adv.advisory, cve: adv.cve, aliases: adv.aliases || [],
      summary: adv.message, details: adv.why, severity: adv.severity, cwe: adv.cwe,
      package: adv.package, lockfile: lockRel, lockfiles: [...locations].sort(), fixedIn: adv.fix || null,
      direct: adv.direct ?? null, scope: signals.scope,
      exposure: signals.exposure, epss: signals.epss, kev: signals.kev,
      kevDueDate: kevEntry?.dueDate || null, ransomware: Boolean(kevEntry?.ransomware),
      exposureWindowDays, forensicTriageRequired,
      reachable: reach.status, reachableEvidence: reach.evidence, reachableNote: reach.note,
      reachabilityBasis: isLifecycle ? 'n/a' : (reachabilityOn ? 'import-scan' : 'disabled'),
      references: adv.references || [], published: adv.published || null,
      detailsMissing: Boolean(adv.detailsMissing),
      score: scoreOf(adv.severity, { ...signals, epss: signals.epss ?? 0 }),
      dueDays: days, band: bandOf(days), reasons,
      firstSeen: dateOnly(firstSeen), dueDate: dateOnly(dueMs), overdue,
      status, worsened,
    };
  });

  // 4. delta: what disappeared (only where the lookup was complete)
  const resolved = [];
  for (const tr of targetReports) {
    if (!tr.coverage.complete) continue;
    const prevAdv = prevState?.targets?.[tr.label]?.advisories || {};
    const present = new Set(items.filter((i) => i.target === tr.label).map((i) => i.key));
    for (const [key, p] of Object.entries(prevAdv)) {
      if (!present.has(key)) resolved.push({ key, target: tr.label, advisory: p.advisory, package: p.package, firstSeen: p.firstSeen ? dateOnly(p.firstSeen) : null });
    }
  }

  // 5. action items: one per package version, ordered by what to do first
  const groups = new Map();
  for (const it of items) {
    const gk = `${it.target}|${it.package.ecosystem}:${it.package.name}@${it.package.version}`;
    if (!groups.has(gk)) groups.set(gk, []);
    groups.get(gk).push(it);
  }
  const actions = [...groups.values()].map((list) => {
    const first = list[0];
    const fixes = list.map((i) => i.fixedIn).filter(Boolean);
    const upgradeTo = maxVersion(fixes);
    const unfixed = list.filter((i) => !i.fixedIn).map((i) => i.advisory);
    const minDays = Math.min(...list.map((i) => i.dueDays));
    const earliest = list.reduce((a, b) => (a.dueDate <= b.dueDate ? a : b));
    const topSev = list.reduce((a, b) => (SEV_RANK[a.severity] <= SEV_RANK[b.severity] ? a : b)).severity;
    const action = {
      target: first.target,
      package: first.package,
      upgradeTo,
      severity: topSev,
      band: bandOf(minDays),
      dueDays: minDays,
      dueDate: earliest.dueDate,
      overdue: list.some((i) => i.overdue),
      score: Math.max(...list.map((i) => i.score)),
      kev: list.some((i) => i.kev),
      epss: list.reduce((m, i) => (i.epss !== null && i.epss > m ? i.epss : m), 0) || null,
      exposure: first.exposure,
      kind: first.kind,
      product: first.product,
      state: first.state,
      direct: first.direct,
      scope: first.scope,
      reachable: first.reachable,
      reachableEvidence: first.reachableEvidence,
      lockfiles: [...new Set(list.flatMap((i) => i.lockfiles))].sort(),
      advisories: list.map((i) => i.advisory),
      fixesAll: unfixed.length === 0,
      unfixedAdvisories: unfixed,
      why: (() => {
        const all = [...new Set(list.flatMap((i) => i.reasons))];
        const specific = all.filter((r) => !/^(critical|high|medium|low) severity$/.test(r));
        return specific.length ? specific : all.slice(0, 1);
      })(),
      isNew: list.some((i) => i.status === 'new'),
    };
    action.steps = hintsFor({ ...action, package: first.package });
    if (upgradeTo && unfixed.length) {
      action.steps.push(`Upgrading does not fix ${unfixed.join(', ')}: no fixed version is published for ${unfixed.length === 1 ? 'it' : 'them'}.`);
    }
    return action;
  }).sort((a, b) => a.dueDays - b.dueDays || b.score - a.score
    || a.package.name.localeCompare(b.package.name))
    .map((a, i) => ({ rank: i + 1, ...a }));

  items.sort((a, b) => a.dueDays - b.dueDays || b.score - a.score || a.key.localeCompare(b.key));

  // 6. coverage, honestly
  const total = targetReports.reduce((n, t) => n + t.packages, 0);
  const sum = (f) => targetReports.reduce((n, t) => n + t.coverage[f], 0);
  const oldest = targetReports.map((t) => t.coverage.oldestFetchedAt).filter(Boolean).sort()[0] || null;
  const advisoryCoverage = {
    source: 'osv', packages: total, checked: sum('checked'), fresh: sum('fresh'),
    stale: sum('stale'), unchecked: sum('unchecked'), detailsMissing: sum('detailsMissing'),
    offline: Boolean(opts.offline), oldestFetchedAt: oldest,
    complete: targetReports.every((t) => t.coverage.complete),
    errors: [...new Set(targetReports.flatMap((t) => t.coverage.errors))].slice(0, 5),
  };
  const lcs = targetReports.map((t) => ({ label: t.label, ...(t.lifecycle || { found: 0, checked: 0, unresolved: [], unmapped: [], tfPins: 0 }) }));
  const componentCoverage = {
    enabled: inventoryOn,
    source: 'endoflife.date',
    found: lcs.reduce((n, l) => n + l.found, 0),
    checked: lcs.reduce((n, l) => n + l.checked, 0),
    unresolved: lcs.flatMap((l) => l.unresolved.map((u) => ({ target: l.label, ...u }))),
    unmapped: [...new Set(lcs.flatMap((l) => l.unmapped))].sort(),
    terraformVersionPins: lcs.reduce((n, l) => n + l.tfPins, 0),
    oldestFetchedAt: eol.status.oldestFetchedAt,
    errors: eol.status.errors,
    // Gate on the lookup, not on what the repo fails to declare: an unset
    // Terraform variable is a gap to show, not a reason to fail every build.
    complete: eol.status.complete && lcs.every((l) => l.unresolved.every((u) => u.reason !== 'end-of-life data unavailable')),
  };
  const checkedAnything = total > 0 || componentCoverage.checked > 0;
  const uncovered = targetReports.flatMap((t) => t.uncovered.map((u) => ({ target: t.label, ...u })));

  const countBy = (list, f) => list.reduce((m, x) => { m[f(x)] = (m[f(x)] || 0) + 1; return m; }, {});

  // CISO BOD 26-04 posture summary
  const kevItems = items.filter((i) => i.kev);
  const bod2604 = {
    kevTotal: kevItems.length,
    kevOverdue: kevItems.filter((i) => i.overdue).length,
    forensicTriageRequired: kevItems.filter((i) => i.forensicTriageRequired).length,
    maxExposureWindowDays: kevItems.reduce((m, i) => Math.max(m, i.exposureWindowDays || 0), 0),
    compliant: kevItems.every((i) => !i.overdue),
  };

  // CIO portfolio rollup & shared vendor/control-plane concentration
  const completeTargets = targetReports.filter((t) => t.coverage.complete).length;
  const concMap = new Map();
  const trackConc = (kind, name, targetLabel, severity) => {
    const k = `${kind}:${name}`;
    let entry = concMap.get(k);
    if (!entry) {
      entry = { kind, name, targets: new Set(), severity };
      concMap.set(k, entry);
    }
    entry.targets.add(targetLabel);
    if (SEV_RANK[severity] < SEV_RANK[entry.severity]) entry.severity = severity;
  };
  for (const it of items) {
    trackConc(it.kind === 'lifecycle' ? 'component' : it.package.ecosystem, it.package.name, it.target, it.severity);
  }
  for (const pf of pinFindings) {
    trackConc(pf.kind, pf.name, pf.target, pf.severity);
  }
  const sharedRisks = [...concMap.values()]
    .filter((e) => e.targets.size >= 2)
    .map((e) => ({
      kind: e.kind,
      name: e.name,
      targetCount: e.targets.size,
      targets: [...e.targets].sort(),
      severity: e.severity,
    }))
    .sort((a, b) => b.targetCount - a.targetCount || SEV_RANK[a.severity] - SEV_RANK[b.severity] || a.name.localeCompare(b.name))
    .slice(0, 20);

  const portfolio = {
    targetsTotal: targetReports.length,
    targetsCompleteCoverage: completeTargets,
    coveragePercent: targetReports.length ? Math.round((completeTargets / targetReports.length) * 100) : 0,
    eolComponents: items.filter((i) => i.kind === 'lifecycle').length,
    overdueKev: bod2604.kevOverdue,
    forensicTriageRequired: bod2604.forensicTriageRequired,
    pinIssuesTotal: pinFindings.length,
    sharedRisks,
  };

  const report = {
    schema: WATCH_SCHEMA,
    generatedAt: new Date(nowMs).toISOString(),
    previousRunAt: prevState?.updatedAt || null,
    firstRun,
    exposure,
    targets: targetReports,
    coverage: {
      advisories: advisoryCoverage,
      components: componentCoverage,
      checkedAnything,
      enrichment: enrichment.status,
      reachability: {
        enabled: reachabilityOn,
        basis: reachabilityOn ? 'import-scan' : 'disabled',
        filesScanned: [...importIndexes.values()].reduce((n, idx) => n + idx.filesScanned, 0),
        truncated: [...importIndexes.values()].some((idx) => idx.truncated),
      },
      pins: pinCoverage,
      uncovered,
      notCovered: NOT_COVERED,
      warnings,
    },
    summary: {
      advisories: items.filter((i) => i.kind === 'advisory').length,
      lifecycle: items.filter((i) => i.kind === 'lifecycle').length,
      packagesAffected: actions.length,
      bySeverity: countBy(items, (i) => i.severity),
      byBand: countBy(actions, (a) => a.band),
      byReachability: countBy(items.filter((i) => i.kind === 'advisory'), (i) => i.reachable),
      kev: items.filter((i) => i.kev).length,
      overdue: items.filter((i) => i.overdue).length,
      noFix: items.filter((i) => i.kind === 'advisory' && !i.fixedIn).length,
      new: items.filter((i) => i.status === 'new').length,
      worsened: items.filter((i) => i.status === 'worsened').length,
      resolved: resolved.length,
      pinIssues: pinFindings.length,
      bod2604,
      suppressed,
    },
    portfolio,
    actions,
    advisories: items,
    pins: pinFindings,
    delta: { resolved },
  };

  // 7. persist state. An incomplete lookup keeps the old entries for that
  // target, so a flaky network cannot make a vulnerability look resolved.
  if (statePath && opts.writeState !== false) {
    const next = { version: 1, updatedAt: report.generatedAt, targets: {} };
    for (const tr of targetReports) {
      const prevAdv = prevState?.targets?.[tr.label]?.advisories || {};
      const advisories = tr.coverage.complete ? {} : { ...prevAdv };
      for (const it of items.filter((i) => i.target === tr.label)) {
        advisories[it.key] = {
          advisory: it.advisory, package: it.package, severity: it.severity,
          kev: it.kev, fixedIn: it.fixedIn, exposure: it.exposure, firstSeen: firstSeenMs.get(it.key), lastSeen: nowMs,
        };
      }
      next.targets[tr.label] = { advisories };
    }
    for (const [label, v] of Object.entries(prevState?.targets || {})) {
      if (!next.targets[label]) next.targets[label] = v;
    }
    try { saveState(statePath, next); } catch (err) {
      report.coverage.warnings.push(`could not write state to ${statePath}: ${err.message}`);
    }
  }

  return report;
}

// ------------------------------------------------------------------ exit

export const FAIL_ON = ['none', 'any', 'new', 'overdue', 'kev', 'critical', 'high', 'medium', 'low'];

/** Should this report fail a pipeline under the given --fail-on policy? */
export function shouldFail(report, failOn = 'any') {
  const a = report.advisories;
  switch (failOn) {
    case 'none': return false;
    case 'any': return a.length > 0;
    case 'new': return a.some((x) => x.status === 'new' || x.status === 'worsened');
    case 'overdue': return a.some((x) => x.overdue);
    case 'kev': return a.some((x) => x.kev);
    default: {
      const rank = SEV_RANK[failOn];
      if (rank === undefined) throw new Error(`unknown --fail-on "${failOn}" (expected: ${FAIL_ON.join(', ')})`);
      return a.some((x) => SEV_RANK[x.severity] <= rank);
    }
  }
}

