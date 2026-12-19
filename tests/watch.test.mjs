// airtight watch: inventory, ranking, delta against the previous run, exit
// policy, and the report itself.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync, readFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { runWatch, parseComponent, componentsFromSbom, slaFor, bandOf, shouldFail } from '../engine/src/watch.mjs';
import { renderWatchMarkdown, renderWatchJson } from '../engine/src/watch-render.mjs';
import { run } from '../engine/src/cli.mjs';
import { scanOne, ROOT } from './helpers.mjs';
import { fakeFetch, LODASH_VULN, VECTOR_ONLY_VULN } from './osv-fake.mjs';

const tmp = () => mkdtempSync(join(tmpdir(), 'airtight-watch-'));
const DAY = 24 * 3600 * 1000;

function repo({ lodash = '4.17.15', devDeps = {} } = {}) {
  const dir = tmp();
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'svc', version: '1.0.0', dependencies: { lodash }, devDependencies: devDeps }, null, 2));
  const packages = { '': { name: 'svc', version: '1.0.0' }, 'node_modules/lodash': { version: lodash } };
  for (const [n, v] of Object.entries(devDeps)) packages[`node_modules/${n}`] = { version: v, dev: true };
  writeFileSync(join(dir, 'package-lock.json'), JSON.stringify({ name: 'svc', version: '1.0.0', lockfileVersion: 3, packages }));
  return dir;
}

const BASE = {
  batch: { 'lodash@4.17.15': [LODASH_VULN.id] },
  vulns: { [LODASH_VULN.id]: LODASH_VULN },
  epss: { 'CVE-2021-23337': 0.14 },
};

async function watch(dir, cfg, extra = {}) {
  return runWatch({
    root: dir, paths: ['.'], cacheDir: join(dir, '.airtight', 'cache'),
    fetchImpl: fakeFetch(cfg), statePath: join(dir, 'state.json'), ...extra,
  });
}

// ---- inputs ---------------------------------------------------------------

test('parseComponent reads ecosystem:name@version and purls', () => {
  assert.deepEqual(parseComponent('npm:lodash@4.17.15'), { name: 'lodash', version: '4.17.15', ecosystem: 'npm' });
  assert.deepEqual(parseComponent('npm:@scope/pkg@1.2.3'), { name: '@scope/pkg', version: '1.2.3', ecosystem: 'npm' });
  assert.deepEqual(parseComponent('pypi:requests@2.31.0'), { name: 'requests', version: '2.31.0', ecosystem: 'PyPI' });
  assert.deepEqual(parseComponent('pkg:npm/%40scope/pkg@1.2.3'), { name: '@scope/pkg', version: '1.2.3', ecosystem: 'npm' });
  assert.deepEqual(parseComponent('pkg:golang/github.com/x/y@v1.0.0'), { name: 'github.com/x/y', version: 'v1.0.0', ecosystem: 'Go' });
  assert.equal(parseComponent('pkg:golang/github.com/x/y@v1.0.0').ecosystem, 'Go');
  assert.deepEqual(parseComponent('maven:org.apache.logging.log4j:log4j-core@2.14.1'), { name: 'org.apache.logging.log4j:log4j-core', version: '2.14.1', ecosystem: 'Maven' });
  assert.deepEqual(parseComponent('composer:symfony/http-kernel@6.4.0'), { name: 'symfony/http-kernel', version: '6.4.0', ecosystem: 'Packagist' });
  assert.deepEqual(parseComponent('gem:rack@2.2.8'), { name: 'rack', version: '2.2.8', ecosystem: 'RubyGems' });
  assert.deepEqual(parseComponent('nuget:Newtonsoft.Json@13.0.1'), { name: 'Newtonsoft.Json', version: '13.0.1', ecosystem: 'NuGet' });
  assert.equal(parseComponent('lodash'), null);
  assert.equal(parseComponent('npm:lodash'), null);
  assert.equal(parseComponent('elixir:phoenix@1.7.0'), null);
});

test('componentsFromSbom reads CycloneDX purls', () => {
  const sbom = JSON.stringify({ components: [{ purl: 'pkg:npm/lodash@4.17.15' }, { purl: 'pkg:hex/plug@1.15.0' }, { name: 'no-purl' }] });
  assert.deepEqual(componentsFromSbom(sbom), [{ name: 'lodash', version: '4.17.15', ecosystem: 'npm' }]);
});

test('a declared stack can be checked without a repo', async () => {
  const dir = tmp();
  try {
    const report = await runWatch({
      root: dir, paths: [], components: ['npm:lodash@4.17.15', 'nonsense'], statePath: null,
      cacheDir: join(dir, 'c'), fetchImpl: fakeFetch(BASE),
    });
    assert.equal(report.targets[0].label, 'components');
    assert.equal(report.summary.advisories, 1);
    assert.ok(report.coverage.warnings.some((w) => /nonsense/.test(w)));
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

// ---- ranking --------------------------------------------------------------

test('SLA clocks: KEV and exposed-critical are 48h; dev-only is relaxed', () => {
  assert.equal(slaFor('medium', { kev: true, epss: 0, exposure: 'unknown', scope: 'prod' }).days, 2);
  assert.equal(slaFor('critical', { kev: false, epss: 0, exposure: 'internet-facing', scope: 'prod' }).days, 2);
  assert.equal(slaFor('critical', { kev: false, epss: 0, exposure: 'internal', scope: 'prod' }).days, 7);
  assert.equal(slaFor('high', { kev: false, epss: 0, exposure: 'unknown', scope: 'prod' }).days, 30);
  assert.equal(slaFor('high', { kev: false, epss: 0.6, exposure: 'unknown', scope: 'prod' }).days, 7);
  assert.equal(slaFor('critical', { kev: false, epss: 0, exposure: 'internal', scope: 'dev' }).days, 30);
  assert.equal(slaFor('critical', { kev: true, epss: 0, exposure: 'internal', scope: 'dev' }).days, 2);
  assert.equal(bandOf(2), 'now');
  assert.equal(bandOf(7), 'soon');
  assert.equal(bandOf(180), 'backlog');
});

test('the same advisory ranks higher when exposed to the internet', async () => {
  const dir = repo();
  try {
    const noEpss = { ...BASE, epss: {} };
    const exposed = await watch(dir, noEpss, { exposure: 'internet-facing', statePath: null });
    const internal = await watch(dir, noEpss, { exposure: 'internal', statePath: null });
    assert.ok(exposed.advisories[0].score > internal.advisories[0].score);
    assert.ok(exposed.advisories[0].dueDays < internal.advisories[0].dueDays);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('KEV listing puts an advisory in the "now" band and marks it', async () => {
  const dir = repo();
  try {
    const report = await watch(dir, { ...BASE, kev: ['CVE-2021-23337'] }, { statePath: null });
    assert.equal(report.actions[0].band, 'now');
    assert.equal(report.actions[0].kev, true);
    assert.equal(report.summary.kev, 1);
    assert.match(renderWatchMarkdown(report), /KEV/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('actions group by package, name the target version, and order by urgency', async () => {
  const dir = repo({ devDeps: { requests: '2.0.0' } });
  try {
    const other = { ...LODASH_VULN, id: 'GHSA-other-0001', aliases: [], database_specific: { severity: 'LOW' },
      affected: [{ package: { name: 'requests', ecosystem: 'npm' }, ranges: [{ events: [{ fixed: '2.1.0' }] }] }] };
    const report = await watch(dir, {
      batch: { 'lodash@4.17.15': [LODASH_VULN.id, 'GHSA-second-0002'], 'requests@2.0.0': [other.id] },
      vulns: {
        [LODASH_VULN.id]: LODASH_VULN,
        'GHSA-second-0002': { ...LODASH_VULN, id: 'GHSA-second-0002', aliases: [], affected: [{ package: { name: 'lodash', ecosystem: 'npm' }, ranges: [{ events: [{ fixed: '4.17.99' }] }] }] },
        [other.id]: other,
      },
    }, { statePath: null });
    assert.equal(report.actions.length, 2);
    assert.equal(report.actions[0].package.name, 'lodash');
    assert.equal(report.actions[0].upgradeTo, '4.17.99');          // one upgrade fixes both
    assert.equal(report.actions[0].advisories.length, 2);
    assert.equal(report.actions[1].scope, 'dev');
    assert.match(report.actions[0].steps[0], /npm install lodash@4\.17\.99/);
    assert.match(report.actions[1].steps[0], /npm install -D requests@2\.1\.0/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('an advisory with no fix is its own section and says what to do', async () => {
  const dir = repo();
  try {
    const nofix = { ...LODASH_VULN, affected: [{ package: { name: 'lodash', ecosystem: 'npm' }, ranges: [{ events: [{ introduced: '0' }] }] }] };
    const report = await watch(dir, { ...BASE, vulns: { [LODASH_VULN.id]: nofix } }, { statePath: null });
    assert.equal(report.summary.noFix, 1);
    assert.equal(report.actions[0].upgradeTo, null);
    const md = renderWatchMarkdown(report);
    assert.match(md, /no fixed version available/);
    assert.match(md, /## No fixed version published/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

// ---- delta against the previous run --------------------------------------

test('first run is a baseline; the second reports only what changed', async () => {
  const dir = repo();
  try {
    let t = Date.parse('2026-12-01T00:00:00Z');
    const r1 = await watch(dir, BASE, { now: () => t });
    assert.equal(r1.firstRun, true);
    assert.equal(r1.summary.new, 1);
    assert.ok(existsSync(join(dir, 'state.json')));

    t += 8 * 3600 * 1000 + DAY;
    const r2 = await watch(dir, BASE, { now: () => t });
    assert.equal(r2.firstRun, false);
    assert.equal(r2.summary.new, 0);
    assert.equal(r2.advisories[0].status, 'known');
    assert.equal(r2.advisories[0].firstSeen, '2026-12-01');           // age survives the run
    assert.equal(shouldFail(r2, 'new'), false);
    assert.equal(shouldFail(r2, 'any'), true);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('an advisory published against an unchanged lockfile shows up as new', async () => {
  const dir = repo();
  try {
    let t = Date.parse('2026-12-01T00:00:00Z');
    await watch(dir, { batch: {}, vulns: {} }, { now: () => t });
    t += DAY;
    const r2 = await watch(dir, BASE, { now: () => t });
    assert.equal(r2.summary.new, 1);
    assert.equal(shouldFail(r2, 'new'), true);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('worsened: added to KEV, and a fix becoming available, are called out', async () => {
  const dir = repo();
  try {
    let t = Date.parse('2026-12-01T00:00:00Z');
    const nofix = { ...LODASH_VULN, affected: [{ package: { name: 'lodash', ecosystem: 'npm' }, ranges: [{ events: [{ introduced: '0' }] }] }] };
    await watch(dir, { ...BASE, vulns: { [LODASH_VULN.id]: nofix } }, { now: () => t });
    t += DAY;
    const r2 = await watch(dir, { ...BASE, kev: ['CVE-2021-23337'] }, { now: () => t });
    assert.equal(r2.advisories[0].status, 'worsened');
    assert.deepEqual(r2.advisories[0].worsened.sort(), ['added to CISA KEV', 'fix became available (4.17.21)'].sort());
    assert.match(renderWatchMarkdown(r2), /WORSE/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('due dates run from first sight, and overdue is flagged', async () => {
  const dir = repo();
  try {
    let t = Date.parse('2026-12-01T00:00:00Z');
    await watch(dir, BASE, { now: () => t });
    t += 40 * DAY;
    const r = await watch(dir, BASE, { now: () => t });
    assert.equal(r.advisories[0].overdue, true);
    assert.equal(shouldFail(r, 'overdue'), true);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('resolved: a fixed advisory drops out, but only when the lookup was complete', async () => {
  const dir = repo();
  try {
    let t = Date.parse('2026-12-01T00:00:00Z');
    await watch(dir, BASE, { now: () => t });

    // Network down: the advisory must NOT be reported resolved, and stays in state.
    t += DAY;
    const down = await watch(dir, { failOsv: true }, { now: () => t, maxAgeMs: 0 });
    assert.equal(down.coverage.advisories.complete, false);
    assert.equal(down.delta.resolved.length, 0);

    // Network back and the project upgraded lodash: now it is resolved.
    t += DAY;
    writeFileSync(join(dir, 'package-lock.json'), JSON.stringify({
      lockfileVersion: 3,
      packages: { '': { name: 'svc' }, 'node_modules/lodash': { version: '4.17.21' } },
    }));
    const ok = await watch(dir, { batch: {} }, { now: () => t });
    assert.equal(ok.coverage.advisories.complete, true);
    assert.equal(ok.summary.resolved, 1);
    assert.equal(ok.delta.resolved[0].advisory, LODASH_VULN.id);
    assert.match(renderWatchMarkdown(ok), /RESOLVED/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

// ---- coverage honesty -----------------------------------------------------

test('an unreachable advisory service yields an INCOMPLETE report, not a clean one', async () => {
  const dir = repo();
  try {
    const report = await watch(dir, { failOsv: true, failEnrich: true }, { statePath: null });
    assert.equal(report.coverage.advisories.complete, false);
    assert.equal(report.summary.advisories, 0);
    const md = renderWatchMarkdown(report);
    assert.match(md, /INCOMPLETE/);
    assert.doesNotMatch(md, /No known advisories/);
    assert.match(md, /NOT CHECKED/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('an empty inventory is reported as nothing checked', async () => {
  const dir = tmp();
  try {
    const report = await runWatch({ root: dir, paths: ['.'], statePath: null, cacheDir: join(dir, 'c'), fetchImpl: fakeFetch({}) });
    assert.equal(report.coverage.checkedAnything, false);
    assert.match(renderWatchMarkdown(report), /NOTHING WAS CHECKED/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('manifests that cannot be read are listed, not skipped silently', async () => {
  const dir = repo();
  try {
    writeFileSync(join(dir, 'mix.lock'), '%{}\n');
    writeFileSync(join(dir, 'pubspec.lock'), 'packages: {}\n');
    const report = await watch(dir, BASE, { statePath: null });
    const files = report.coverage.uncovered.map((u) => u.file).sort();
    assert.deepEqual(files, ['mix.lock', 'pubspec.lock']);
    assert.match(renderWatchMarkdown(report), /NOT read/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('import-level reachability tags prod, test-only, transitive-only, and not-imported honestly', async () => {
  const dir = tmp();
  try {
    writeFileSync(join(dir, 'package.json'), JSON.stringify({
      name: 'svc', version: '1.0.0',
      dependencies: { lodash: '4.17.15', unused: '1.0.0' },
      devDependencies: { jestlib: '1.0.0' },
    }));
    writeFileSync(join(dir, 'package-lock.json'), JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { name: 'svc', version: '1.0.0' },
        'node_modules/lodash': { version: '4.17.15' },
        'node_modules/unused': { version: '1.0.0' },
        'node_modules/jestlib': { version: '1.0.0', dev: true },
        'node_modules/subdep': { version: '1.0.0' },
      },
    }));
    const { mkdirSync } = await import('node:fs');
    mkdirSync(join(dir, 'src'), { recursive: true });
    mkdirSync(join(dir, 'tests'), { recursive: true });
    writeFileSync(join(dir, 'src', 'app.js'), "import _ from 'lodash/merge';\nexport const x = _;\n");
    writeFileSync(join(dir, 'tests', 'app.test.js'), "import 'jestlib';\n");

    const mkVuln = (id, name) => ({
      ...LODASH_VULN, id, aliases: [],
      affected: [{ package: { name, ecosystem: 'npm' }, ranges: [{ events: [{ fixed: '9.0.0' }] }] }],
    });
    const report = await watch(dir, {
      batch: {
        'lodash@4.17.15': ['GHSA-lod-1'],
        'unused@1.0.0': ['GHSA-unu-1'],
        'jestlib@1.0.0': ['GHSA-jst-1'],
        'subdep@1.0.0': ['GHSA-sub-1'],
      },
      vulns: {
        'GHSA-lod-1': mkVuln('GHSA-lod-1', 'lodash'),
        'GHSA-unu-1': mkVuln('GHSA-unu-1', 'unused'),
        'GHSA-jst-1': mkVuln('GHSA-jst-1', 'jestlib'),
        'GHSA-sub-1': mkVuln('GHSA-sub-1', 'subdep'),
      },
    }, { statePath: null });

    const byPkg = Object.fromEntries(report.advisories.map((a) => [a.package.name, a]));
    assert.equal(byPkg.lodash.reachable, 'imported-prod');
    assert.equal(byPkg.lodash.reachableEvidence, 'src/app.js:1');
    assert.equal(byPkg.jestlib.reachable, 'imported-test-only');
    assert.equal(byPkg.unused.reachable, 'not-imported');
    assert.equal(byPkg.subdep.reachable, 'transitive-only');
    assert.equal(report.summary.byReachability['imported-prod'], 1);
    assert.match(renderWatchMarkdown(report), /imported-prod/);
    assert.match(renderWatchMarkdown(report), /import-level only/);

    const skipped = await watch(dir, {
      batch: { 'lodash@4.17.15': ['GHSA-lod-1'] },
      vulns: { 'GHSA-lod-1': mkVuln('GHSA-lod-1', 'lodash') },
    }, { statePath: null, reachability: false });
    assert.equal(skipped.advisories[0].reachable, 'unknown');
    assert.equal(skipped.coverage.reachability.enabled, false);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a package.json with no lockfile is flagged: nothing is pinned', async () => {
  const dir = tmp();
  try {
    writeFileSync(join(dir, 'package.json'), '{"name":"x","dependencies":{"a":"^1.0.0"}}');
    const report = await runWatch({ root: dir, paths: ['.'], statePath: null, cacheDir: join(dir, 'c'), fetchImpl: fakeFetch({}) });
    assert.equal(report.coverage.uncovered[0].reason, 'no-lockfile');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('degraded enrichment is stated, and ranking falls back to severity and exposure', async () => {
  const dir = repo();
  try {
    const report = await watch(dir, { ...BASE, failEnrich: true }, { statePath: null });
    assert.equal(report.coverage.enrichment.kev, 'unavailable');
    assert.equal(report.advisories[0].epss, null);
    assert.match(renderWatchMarkdown(report), /Ranking is degraded/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('only CVE identifiers are sent to the exploit-signal services', async () => {
  const dir = repo();
  try {
    const f = fakeFetch(BASE);
    await runWatch({ root: dir, paths: ['.'], statePath: null, cacheDir: join(dir, 'c'), fetchImpl: f });
    assert.deepEqual(f.calls.epss, [['CVE-2021-23337']]);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

// ---- the command ----------------------------------------------------------

async function cli(dir, args, fetchImpl) {
  const prevCwd = process.cwd();
  const prevFetch = globalThis.fetch;
  globalThis.fetch = fetchImpl;
  process.chdir(dir);
  const out = [];
  const err = [];
  try {
    const code = await run(['watch', ...args], { out: (s) => out.push(s), err: (s) => err.push(s) });
    return { code, out: out.join('\n'), err: err.join('\n') };
  } finally { process.chdir(prevCwd); globalThis.fetch = prevFetch; }
}

test('cli watch: markdown by default, json on request, exit codes follow --fail-on', async () => {
  const dir = repo();
  try {
    const md = await cli(dir, ['.', '--exposure', 'internet-facing'], fakeFetch(BASE));
    assert.equal(md.code, 2, md.err);
    assert.match(md.out, /^# Dependency watch report/);
    assert.match(md.out, /Action items/);

    const none = await cli(dir, ['.', '--fail-on', 'none', '--no-state'], fakeFetch(BASE));
    assert.equal(none.code, 0);

    const crit = await cli(dir, ['.', '--fail-on', 'critical', '--no-state'], fakeFetch(BASE));
    assert.equal(crit.code, 0);                 // only a high advisory exists

    const json = await cli(dir, ['.', '--json', '--no-state'], fakeFetch(BASE));
    const parsed = JSON.parse(json.out);
    assert.equal(parsed.schema, 'airtight.watch/1');
    assert.equal(parsed.actions[0].package.name, 'lodash');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('cli watch --require-advisories fails when the lookup could not complete', async () => {
  const dir = repo();
  try {
    const r = await cli(dir, ['.', '--require-advisories', '--no-state'], fakeFetch({ failOsv: true }));
    assert.equal(r.code, 1);
    assert.match(r.out, /INCOMPLETE/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('cli watch --out writes the report and still prints the verdict', async () => {
  const dir = repo();
  try {
    const r = await cli(dir, ['.', '--out', 'reports/watch.md', '--fail-on', 'none', '--no-state'], fakeFetch(BASE));
    assert.match(readFileSync(join(dir, 'reports', 'watch.md'), 'utf8'), /^# Dependency watch report/);
    assert.match(r.out, /report written to reports\/watch\.md/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('cli watch --component checks a stack with no repo, and rejects a bad --fail-on', async () => {
  const dir = tmp();
  try {
    const r = await cli(dir, ['--component', 'npm:lodash@4.17.15', '--no-state', '--format', 'json'], fakeFetch(BASE));
    assert.equal(JSON.parse(r.out).summary.advisories, 1);
    const bad = await cli(dir, ['--fail-on', 'sometimes'], fakeFetch(BASE));
    assert.equal(bad.code, 1);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('renderWatchJson round-trips', async () => {
  const dir = repo();
  try {
    const report = await watch(dir, BASE, { statePath: null });
    assert.deepEqual(JSON.parse(renderWatchJson(report)).summary, report.summary);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('BOD 26-04 posture and multi-repo portfolio concentration rollup', async () => {
  const root = tmp();
  const { mkdirSync } = await import('node:fs');
  const svcA = join(root, 'svc-a');
  const svcB = join(root, 'svc-b');
  mkdirSync(svcA, { recursive: true });
  mkdirSync(svcB, { recursive: true });
  for (const d of [svcA, svcB]) {
    writeFileSync(join(d, 'package.json'), JSON.stringify({ name: 'svc', version: '1.0.0', dependencies: { lodash: '4.17.15' } }));
    writeFileSync(join(d, 'package-lock.json'), JSON.stringify({
      lockfileVersion: 3,
      packages: { '': { name: 'svc' }, 'node_modules/lodash': { version: '4.17.15' } },
    }));
  }
  try {
    let t = Date.parse('2026-12-01T00:00:00Z');
    const statePath = join(root, 'state.json');
    const cfg = { ...BASE, kev: ['CVE-2021-23337'] };
    const first = await runWatch({
      root, paths: ['svc-a', 'svc-b'], exposure: 'internet-facing', statePath,
      cacheDir: join(root, 'cache'), fetchImpl: fakeFetch(cfg), now: () => t,
    });
    assert.equal(first.portfolio.targetsTotal, 2);
    assert.equal(first.portfolio.targetsCompleteCoverage, 2);
    assert.equal(first.portfolio.coveragePercent, 100);
    assert.equal(first.portfolio.sharedRisks.length, 1);
    assert.equal(first.portfolio.sharedRisks[0].name, 'lodash');
    assert.equal(first.portfolio.sharedRisks[0].targetCount, 2);
    assert.equal(first.summary.bod2604.kevTotal, 2);
    assert.equal(first.summary.bod2604.forensicTriageRequired, 2);
    assert.equal(first.summary.bod2604.compliant, true);
    const md = renderWatchMarkdown(first);
    assert.match(md, /BOD 26-04 posture/);
    assert.match(md, /Portfolio & vendor concentration/);
    assert.match(md, /lodash/);

    // Advance 4 days past the 2-day KEV SLA -> non-compliant
    t += 4 * DAY;
    const late = await runWatch({
      root, paths: ['svc-a', 'svc-b'], exposure: 'internet-facing', statePath,
      cacheDir: join(root, 'cache'), fetchImpl: fakeFetch(cfg), now: () => t,
    });
    assert.equal(late.summary.bod2604.kevOverdue, 2);
    assert.equal(late.summary.bod2604.compliant, false);
    assert.equal(late.summary.bod2604.maxExposureWindowDays, 4);
    assert.match(renderWatchMarkdown(late), /NON-COMPLIANT/);
  } finally { rmSync(root, { recursive: true, force: true }); }
});

// ---- dep/wildcard-version false positives --------------------------------

test('dep/wildcard-version does not fire on exact pins or on non-dependency keys', () => {
  const pass = scanOne(resolve(ROOT, 'fixtures/pass/dep/wildcard-version/package.json'));
  assert.deepEqual(pass.findings.filter((f) => f.rule === 'dep/wildcard-version'), []);
});

test('dep/wildcard-version still fires on each wildcard in a dependency section', () => {
  const flag = scanOne(resolve(ROOT, 'fixtures/flag/dep/wildcard-version/package.json'));
  const hits = flag.findings.filter((f) => f.rule === 'dep/wildcard-version');
  assert.deepEqual(hits.map((f) => f.line), [3, 4, 5, 6]);
});
