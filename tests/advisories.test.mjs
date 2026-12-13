// Advisory lookup: the two-step OSV protocol, pagination, retry, cache
// freshness, and above all that a failed lookup is never silent.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { lookupAdvisories, describeCoverage, mapSeverity } from '../engine/src/osv.mjs';
import { compareVersions, maxVersion } from '../engine/src/version.mjs';
import { run } from '../engine/src/cli.mjs';
import { fakeFetch, LODASH_VULN, MULTI_LINE_VULN, VECTOR_ONLY_VULN } from './osv-fake.mjs';

const lodash = (v = '4.17.15') => ({ name: 'lodash', version: v, ecosystem: 'npm', lockfile: 'package-lock.json' });
const tmp = () => mkdtempSync(join(tmpdir(), 'airtight-adv-'));

test('batch answers carry only ids, so full records are fetched for severity and fix', async () => {
  const dir = tmp();
  try {
    const fetchImpl = fakeFetch({
      batch: { 'lodash@4.17.15': [LODASH_VULN.id] },
      vulns: { [LODASH_VULN.id]: LODASH_VULN },
    });
    const { advisories, coverage } = await lookupAdvisories([lodash()], { cacheDir: dir, fetchImpl });
    assert.equal(advisories.length, 1);
    const f = advisories[0];
    assert.equal(f.severity, 'high');          // not the 'medium' default
    assert.equal(f.fix, '4.17.21');
    assert.equal(f.cve, 'CVE-2021-23337');
    assert.equal(f.cwe, 'CWE-77');
    assert.equal(f.reachable, 'unknown');
    assert.deepEqual(fetchImpl.calls.vuln, [LODASH_VULN.id]);
    assert.equal(coverage.complete, true);
    assert.equal(coverage.checked, 1);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('the fix chosen is the one for the release line in use', async () => {
  const dir = tmp();
  try {
    const fetchImpl = fakeFetch({
      batch: { 'lodash@4.17.15': [MULTI_LINE_VULN.id] },
      vulns: { [MULTI_LINE_VULN.id]: MULTI_LINE_VULN },
    });
    const { advisories } = await lookupAdvisories([lodash()], { cacheDir: dir, fetchImpl });
    assert.equal(advisories[0].fix, '4.17.19');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a CVSS vector string is scored rather than defaulting to medium', () => {
  assert.equal(mapSeverity(VECTOR_ONLY_VULN), 'critical');
});

test('paginated batch results are followed to the end', async () => {
  const dir = tmp();
  try {
    const ids = ['A-1', 'A-2', 'A-3', 'A-4'];
    const fetchImpl = fakeFetch({
      batch: { 'lodash@4.17.15': { ids: ['A-1'], pages: [['A-2'], ['A-3', 'A-4']] } },
      vulns: Object.fromEntries(ids.map((id) => [id, { ...LODASH_VULN, id, aliases: [] }])),
    });
    const { advisories, coverage } = await lookupAdvisories([lodash()], { cacheDir: dir, fetchImpl });
    assert.deepEqual(advisories.map((a) => a.advisory).sort(), ids);
    assert.equal(fetchImpl.calls.batch.length, 3);
    assert.equal(coverage.complete, true);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a transient failure is retried once', async () => {
  const dir = tmp();
  try {
    const fetchImpl = fakeFetch({
      flaky: 1,
      batch: { 'lodash@4.17.15': [LODASH_VULN.id] },
      vulns: { [LODASH_VULN.id]: LODASH_VULN },
    });
    const { advisories, coverage } = await lookupAdvisories([lodash()], { cacheDir: dir, fetchImpl });
    assert.equal(advisories.length, 1);
    assert.equal(coverage.complete, true);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a failed lookup is reported as NOT CHECKED, never as clean', async () => {
  const dir = tmp();
  try {
    const { advisories, coverage } = await lookupAdvisories([lodash()], {
      cacheDir: dir, fetchImpl: fakeFetch({ failOsv: true }),
    });
    assert.deepEqual(advisories, []);
    assert.equal(coverage.complete, false);
    assert.equal(coverage.unchecked, 1);
    assert.match(describeCoverage(coverage), /INCOMPLETE.*NOT CHECKED/);
    assert.ok(coverage.errors.length > 0);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('offline with no cache says so', async () => {
  const dir = tmp();
  try {
    const { coverage } = await lookupAdvisories([lodash()], { cacheDir: dir, offline: true });
    assert.equal(coverage.complete, false);
    assert.equal(coverage.offline, true);
    assert.match(describeCoverage(coverage), /INCOMPLETE \(offline\)/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('cached answers expire: new advisories on an unchanged lockfile are found', async () => {
  const dir = tmp();
  try {
    let t = 1_000_000;
    const first = fakeFetch({ batch: {} });
    const r1 = await lookupAdvisories([lodash()], { cacheDir: dir, fetchImpl: first, now: () => t });
    assert.equal(r1.advisories.length, 0);

    // Inside the TTL the cache answers and the network is not asked.
    const second = fakeFetch({ batch: { 'lodash@4.17.15': [LODASH_VULN.id] }, vulns: { [LODASH_VULN.id]: LODASH_VULN } });
    t += 60_000;
    const r2 = await lookupAdvisories([lodash()], { cacheDir: dir, fetchImpl: second, now: () => t });
    assert.equal(r2.advisories.length, 0);
    assert.equal(second.calls.batch.length, 0);

    // Past the TTL a new advisory published since is picked up.
    t += 7 * 3600 * 1000;
    const r3 = await lookupAdvisories([lodash()], { cacheDir: dir, fetchImpl: second, now: () => t });
    assert.equal(r3.advisories.length, 1);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('stale cache used because the network failed is flagged stale, not fresh', async () => {
  const dir = tmp();
  try {
    let t = 1_000_000;
    await lookupAdvisories([lodash()], {
      cacheDir: dir, now: () => t,
      fetchImpl: fakeFetch({ batch: { 'lodash@4.17.15': [LODASH_VULN.id] }, vulns: { [LODASH_VULN.id]: LODASH_VULN } }),
    });
    t += 30 * 3600 * 1000;
    const { advisories, coverage } = await lookupAdvisories([lodash()], {
      cacheDir: dir, now: () => t, fetchImpl: fakeFetch({ failOsv: true }),
    });
    assert.equal(advisories.length, 1);       // still reports what it knew
    assert.equal(coverage.stale, 1);
    assert.equal(coverage.complete, false);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a missing advisory record degrades to a flagged finding rather than vanishing', async () => {
  const dir = tmp();
  try {
    const { advisories, coverage } = await lookupAdvisories([lodash()], {
      cacheDir: dir, fetchImpl: fakeFetch({ batch: { 'lodash@4.17.15': ['GHSA-gone'] }, vulns: {} }),
    });
    assert.equal(advisories.length, 1);
    assert.equal(advisories[0].detailsMissing, true);
    assert.equal(coverage.detailsMissing, 1);
    assert.equal(coverage.complete, false);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('version comparison picks the right fix', () => {
  assert.ok(compareVersions('4.17.21', '4.17.9') > 0);
  assert.ok(compareVersions('1.0.0-rc.1', '1.0.0') < 0);
  assert.equal(compareVersions('v1.2.0', '1.2'), 0);
  assert.equal(maxVersion(['4.17.19', '4.17.21', '4.17.2']), '4.17.21');
});

// ---- the detect command, end to end --------------------------------------

async function detectIn(dir, args, fetchImpl) {
  const prevCwd = process.cwd();
  const prevFetch = globalThis.fetch;
  globalThis.fetch = fetchImpl;
  process.chdir(dir);
  const out = [];
  try {
    const code = await run(['detect', '--no-config', '--pack', 'dep', ...args], { out: (s) => out.push(s), err: (s) => out.push(s) });
    return { code, out: out.join('\n') };
  } finally {
    process.chdir(prevCwd);
    globalThis.fetch = prevFetch;
  }
}

function lodashProject() {
  const dir = tmp();
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 't', version: '1.0.0', dependencies: { lodash: '4.17.15' } }, null, 2));
  writeFileSync(join(dir, 'package-lock.json'), JSON.stringify({
    name: 't', version: '1.0.0', lockfileVersion: 3,
    packages: { '': { name: 't', version: '1.0.0' }, 'node_modules/lodash': { version: '4.17.15' } },
  }));
  return dir;
}

test('detect reports advisories for a pinned vulnerable lockfile (no silent skip)', async () => {
  const dir = lodashProject();
  try {
    const fetchImpl = fakeFetch({ batch: { 'lodash@4.17.15': [LODASH_VULN.id] }, vulns: { [LODASH_VULN.id]: LODASH_VULN } });
    const { code, out } = await detectIn(dir, ['--json', '.'], fetchImpl);
    assert.equal(code, 2, out);
    const parsed = JSON.parse(out);
    const adv = parsed.findings.filter((f) => f.rule === 'dep/npm-advisory');
    assert.equal(adv.length, 1);
    assert.equal(adv[0].fix, '4.17.21');
    assert.equal(parsed.advisories.complete, true);
    assert.equal(parsed.advisories.checked, 1);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('detect never hides a failed advisory lookup: visible notice, flag, and optional failure', async () => {
  const dir = lodashProject();
  try {
    const down = fakeFetch({ failOsv: true });
    const text = await detectIn(dir, ['.'], down);
    assert.match(text.out, /INCOMPLETE/);
    assert.match(text.out, /NOT CHECKED/);

    const json = await detectIn(dir, ['--json', '.'], down);
    assert.equal(JSON.parse(json.out).advisories.complete, false);

    // A pipeline that depends on the answer can refuse to pass without it.
    const strict = await detectIn(dir, ['--require-advisories', '.'], down);
    assert.equal(strict.code, 1);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('detect scans the lockfiles of the target path, not the working directory', async () => {
  const outer = tmp();
  const inner = lodashProject();
  try {
    const fetchImpl = fakeFetch({ batch: { 'lodash@4.17.15': [LODASH_VULN.id] }, vulns: { [LODASH_VULN.id]: LODASH_VULN } });
    // cwd is a directory with no lockfile; the target holds the vulnerable one.
    const { out } = await detectIn(outer, ['--json', inner], fetchImpl);
    assert.equal(JSON.parse(out).findings.filter((f) => f.rule === 'dep/npm-advisory').length, 1);
    const clean = await detectIn(inner, ['--json', outer], fakeFetch({}));
    assert.equal(JSON.parse(clean.out).findings.filter((f) => f.rule === 'dep/npm-advisory').length, 0);
  } finally {
    rmSync(outer, { recursive: true, force: true });
    rmSync(inner, { recursive: true, force: true });
  }
});

test('the cache file written by an advisory run is not itself scanned', async () => {
  const dir = lodashProject();
  try {
    const fetchImpl = fakeFetch({ batch: { 'lodash@4.17.15': [LODASH_VULN.id] }, vulns: { [LODASH_VULN.id]: LODASH_VULN } });
    await detectIn(dir, ['--json', '.'], fetchImpl);
    assert.ok(readFileSync(join(dir, '.airtight', 'cache', 'osv.json'), 'utf8').includes('lodash'));
    const again = await detectIn(dir, ['--json', '.'], fakeFetch({ failOsv: true }));
    const files = JSON.parse(again.out).findings.map((f) => f.file);
    assert.ok(!files.some((f) => f.startsWith('.airtight')));
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
