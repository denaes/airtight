// SST / Pulumi TypeScript infrastructure, Lambda, Airflow, mise pins, and the
// report-quality fixes found by running against real repositories.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { scanInfraTs } from '../engine/src/infra-ts.mjs';
import { extractComponents, componentsFromDependencies } from '../engine/src/components.mjs';
import { classifyLifecycle, findCycle } from '../engine/src/eol.mjs';
import { parseLockfile } from '../engine/src/lockfile.mjs';
import { lookupAdvisories } from '../engine/src/osv.mjs';
import { runWatch } from '../engine/src/watch.mjs';
import { renderWatchMarkdown } from '../engine/src/watch-render.mjs';
import { fakeFetch, EOL_FIXTURE, AIRFLOW_AND_LAMBDA_EOL, LODASH_VULN } from './osv-fake.mjs';

const NOW = Date.parse('2026-12-12T00:00:00Z');
const tmp = () => mkdtempSync(join(tmpdir(), 'airtight-ts-'));
const write = (dir, rel, text) => {
  const f = join(dir, rel);
  mkdirSync(join(f, '..'), { recursive: true });
  writeFileSync(f, text);
};
const flat = (r) => r.components.map((c) => c.image || `${c.product}@${c.version}:${c.line}`);

// ---- SST / Pulumi ---------------------------------------------------------

test('sst: Aurora with a pinned version, ignoring comments and nested objects', () => {
  const r = scanInfraTs(`
export function database(net) {
  const cluster = new sst.aws.Aurora('Database', {
    engine: 'postgres',
    // version: '14.0' is the old one, never use it
    version: '17.9',
    scaling: { min: '0.5 ACU', version: 'nested-should-not-count' },
  });
}`, 'infra/db.ts');
  assert.deepEqual(flat(r), ['amazon-aurora-postgresql@17.9:6']);
  assert.deepEqual(r.unresolved, []);
});

test('sst: a database or cache with no version is reported as not pinned, never skipped', () => {
  const r = scanInfraTs(`
const database = new sst.aws.Postgres("Database", { vpc, instance: "t4g.micro" });
const redis = new sst.aws.Redis("Redis", { vpc });
const fn = new sst.aws.Function("Api", { handler: "x.handler" });`, 'infra/sst.config.ts');
  assert.deepEqual(r.components, []);
  assert.equal(r.unresolved.length, 3);
  assert.match(r.unresolved[0].reason, /not pinned/);
  assert.match(r.unresolved[2].reason, /runtime is not pinned/);
});

test('sst: Function runtime, raw Pulumi resources and a non-literal version', () => {
  const r = scanInfraTs(`
import * as aws from '@pulumi/aws';
new sst.aws.Function("A", { handler: "a.h", runtime: "nodejs18.x" });
new aws.lambda.Function("B", { runtime: "python3.9" });
new aws.rds.Instance("C", { engine: "postgres", engineVersion: "13.7" });
new aws.elasticache.ReplicationGroup("D", { engine: "redis", engineVersion: "7.1" });
new aws.eks.Cluster("E", { version: stageVersion });
`, 'infra/x.ts');
  assert.deepEqual(flat(r), [
    'aws-lambda@nodejs18.x:3', 'aws-lambda@python3.9:4',
    'amazon-rds-postgresql@13.7:5', 'amazon-elasticache-redis@7.1:6',
  ]);
  assert.match(r.unresolved[0].reason, /stageVersion is not a literal/);
});

test('sst: image constants are collected and templated ones are listed', () => {
  const r = scanInfraTs(`
import * as sst from 'sst';
const PSQL_IMAGE = 'public.ecr.aws/docker/library/postgres:17.11-alpine';
export const INNGEST_IMAGE = "inngest/inngest:v1.47.0";
const OTHER_IMAGE = \`repo/x:\${tag}\`;
new sst.aws.Service("S", { image: "redis:7-alpine" });`, 'infra/images.ts');
  assert.deepEqual(r.components.map((c) => c.image).sort(), [
    'inngest/inngest:v1.47.0', 'public.ecr.aws/docker/library/postgres:17.11-alpine', 'redis:7-alpine']);
  assert.match(r.unresolved[0].reason, /templated/);
});

test('a TypeScript file that is not infrastructure is left alone', () => {
  const r = scanInfraTs("const x = { version: '1.2.3', engine: 'postgres' }; const FOO_IMAGE = 'a:1';", 'src/app.ts');
  assert.deepEqual(r, { components: [], unresolved: [] });
});

// ---- extraction: SST dirs, mise, Lambda, Airflow --------------------------

test('extract: infra directories, mise tools, Lambda images and runtimes, Airflow', () => {
  const dir = tmp();
  try {
    write(dir, 'infra/stacks/database.ts', "new sst.aws.Aurora('DB', { engine: 'postgres', version: '17.9' });\nconst PSQL_IMAGE = 'postgres:17.11-alpine';\n");
    write(dir, 'src/not-infra.ts', "new sst.aws.Aurora('DB', { engine: 'postgres', version: '1.0' });");
    write(dir, 'mise.toml', '[tools]\nnode = "24.22.1"\npnpm = "12.15.0"\npython = "latest"\naws-cli = { version = "2.15.17" }\n\n[env]\nnode = "999"\n');
    write(dir, 'Dockerfile.fn', 'FROM public.ecr.aws/lambda/nodejs:20\nFROM public.ecr.aws/lambda/python:3.12.2024\nFROM public.ecr.aws/lambda/java:17\n');
    write(dir, 'airflow/Dockerfile', 'FROM apache/airflow:2.10.5-python3.11\n');
    write(dir, 'sam/template.yaml', 'Resources:\n  F:\n    Properties:\n      Runtime: nodejs16.x\n  G:\n    Properties:\n      Runtime: python3.9\n');
    write(dir, 'docker-compose.yml', 'services:\n  r:\n    image: ${REDIS_IMAGE:-redis:7-alpine}\n  t:\n    image: ${OTHER}\n');
    const r = extractComponents(dir);
    const got = r.components.map((c) => `${c.product}@${c.version} ${c.file}:${c.line}`).sort();
    assert.deepEqual(got, [
      'amazon-aurora-postgresql@17.9 infra/stacks/database.ts:1',
      'apache-airflow@2.10.5 airflow/Dockerfile:1',
      'aws-lambda@nodejs16.x sam/template.yaml:4',
      'aws-lambda@nodejs20.x Dockerfile.fn:1',
      'aws-lambda@python3.12 Dockerfile.fn:2',
      'aws-lambda@python3.9 sam/template.yaml:7',
      'nodejs@24.22.1 mise.toml:2',
      'pnpm@12.15.0 mise.toml:3',
      'postgresql@17.11 infra/stacks/database.ts:2',
      'redis@7 docker-compose.yml:3',
    ]);
    const why = r.unresolved.map((u) => `${u.file}:${u.line} ${u.reason}`).join('\n');
    assert.match(why, /mise\.toml:4 "latest" is not a pinned version/);
    assert.match(why, /Dockerfile\.fn:3 tag "17" does not map to a Lambda runtime/);
    assert.match(why, /docker-compose\.yml:5 templated/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('packages that are products themselves: Airflow, Django, NestJS, React', () => {
  const deps = [
    { name: 'apache-airflow', version: '2.10.5', ecosystem: 'PyPI', lockfile: '/r/poetry.lock' },
    { name: 'react', version: '19.2.7', ecosystem: 'npm', lockfile: '/r/package-lock.json' },
    { name: 'react', version: '19.2.7', ecosystem: 'npm', lockfile: '/r/package-lock.json' },
    { name: 'left-pad', version: '1.0.0', ecosystem: 'npm', lockfile: '/r/package-lock.json' },
  ];
  const c = componentsFromDependencies(deps, (f) => f.replace('/r/', ''));
  assert.deepEqual(c.map((x) => `${x.product}@${x.version} ${x.file}`), ['apache-airflow@2.10.5 poetry.lock', 'react@19.2.7 package-lock.json']);
});

// ---- lifecycle semantics --------------------------------------------------

test('lambda: deprecation date is when patches stop; target stays in the same family', () => {
  const c = AIRFLOW_AND_LAMBDA_EOL['aws-lambda'];
  const dead = classifyLifecycle('aws-lambda', 'nodejs18.x', c, NOW);
  assert.equal(dead.state, 'end-of-life');
  assert.equal(dead.severity, 'high');
  assert.match(dead.summary, /deprecated on 2025-09-01.*no more security patches/);
  assert.equal(dead.target, 'nodejs22.x');                   // nodejs20.x is deprecated too; never python
  assert.equal(classifyLifecycle('aws-lambda', 'python3.9', c, NOW).target, 'python3.12');
  assert.match(classifyLifecycle('aws-lambda', 'nodejs16.x', c, NOW).summary, /^aws-lambda nodejs16\.x was deprecated|function updates/);
  assert.equal(classifyLifecycle('aws-lambda', 'nodejs22.x', c, NOW), null);
  assert.deepEqual(classifyLifecycle('aws-lambda', 'java99', c, NOW), { unknownCycle: true });
});

test('airflow: an end-of-life line is flagged and points at a supported one', () => {
  const r = classifyLifecycle('apache-airflow', '2.10.5', AIRFLOW_AND_LAMBDA_EOL['apache-airflow'], NOW);
  assert.equal(r.state, 'end-of-life');
  assert.equal(r.target, '3.1');
});

test('a bare major tag floats to the newest minor and is not called "behind"', () => {
  const redis = AIRFLOW_AND_LAMBDA_EOL.redis;
  assert.equal(findCycle(redis, '7').cycle, '7.4');
  assert.equal(findCycle(redis, '7').floating, true);
  assert.equal(classifyLifecycle('redis', '7', redis, NOW), null);
  assert.equal(findCycle(redis, '9'), null);
});

// ---- lockfile + advisory quality -----------------------------------------

test('pnpm: a lockfile written as two YAML documents is read, not silently empty', () => {
  const doc = `---
lockfileVersion: '9.0'
importers:
  .:
    packageManagerDependencies:
      pnpm:
        specifier: 12.15.0
        version: 12.15.0
packages:
  '@pnpm/exe@12.15.0':
    resolution: {integrity: sha512-x}

---
lockfileVersion: '9.0'
settings:
  autoInstallPeers: true
importers:
  .:
    dependencies:
      lodash:
        specifier: 4.17.15
        version: 4.17.15
packages:
  lodash@4.17.15:
    resolution: {integrity: sha512-y}
  '@nestjs/core@11.1.23':
    resolution: {integrity: sha512-z}
snapshots:
  lodash@4.17.15: {}
`;
  const names = parseLockfile('pnpm-lock.yaml', doc).dependencies.map((d) => `${d.name}@${d.version}`).sort();
  assert.deepEqual(names, ['@nestjs/core@11.1.23', '@pnpm/exe@12.15.0', 'lodash@4.17.15']);
});

test('one issue published as GHSA, PYSEC and CVE is one advisory with every id kept', async () => {
  const dir = tmp();
  try {
    const ghsa = { ...LODASH_VULN, id: 'GHSA-aaaa-bbbb-cccc', aliases: ['CVE-2099-0001', 'PYSEC-2099-1'], database_specific: { severity: 'MODERATE' } };
    const pysec = { id: 'PYSEC-2099-1', summary: 'same issue', aliases: ['CVE-2099-0001', 'GHSA-aaaa-bbbb-cccc'], database_specific: { severity: 'CRITICAL' },
      affected: [{ package: { name: 'lodash', ecosystem: 'npm' }, ranges: [{ events: [{ fixed: '4.17.99' }] }] }] };
    const other = { ...LODASH_VULN, id: 'GHSA-zzzz-zzzz-zzzz', aliases: ['CVE-2099-0002'] };
    const { advisories } = await lookupAdvisories([{ name: 'lodash', version: '4.17.15', ecosystem: 'npm', lockfile: 'package-lock.json' }], {
      cacheDir: dir,
      fetchImpl: fakeFetch({
        batch: { 'lodash@4.17.15': ['GHSA-aaaa-bbbb-cccc', 'PYSEC-2099-1', 'GHSA-zzzz-zzzz-zzzz'] },
        vulns: { 'GHSA-aaaa-bbbb-cccc': ghsa, 'PYSEC-2099-1': pysec, 'GHSA-zzzz-zzzz-zzzz': other },
      }),
    });
    assert.equal(advisories.length, 2);
    const merged = advisories.find((a) => a.advisory === 'GHSA-aaaa-bbbb-cccc');
    assert.deepEqual(merged.aliases.sort(), ['CVE-2099-0001', 'PYSEC-2099-1']);
    assert.equal(merged.cve, 'CVE-2099-0001');
    assert.equal(merged.severity, 'critical');                 // the most severe of the records
    assert.equal(merged.fix, '4.17.99');                       // the highest fix, so one upgrade closes all
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

// ---- through watch --------------------------------------------------------

test('watch: the same advisory in two lockfiles is one item with both locations; empty lockfiles are flagged', async () => {
  const dir = tmp();
  try {
    const lock = (v) => JSON.stringify({ lockfileVersion: 3, packages: { '': { name: 'x' }, 'node_modules/lodash': { version: v } } });
    write(dir, 'package-lock.json', lock('4.17.15'));
    write(dir, 'tools/package-lock.json', lock('4.17.15'));
    write(dir, 'broken/pnpm-lock.yaml', 'lockfileVersion: "9.0"\n');
    const report = await runWatch({
      root: dir, paths: ['.'], statePath: null, inventory: false, cacheDir: join(dir, 'c'),
      fetchImpl: fakeFetch({ batch: { 'lodash@4.17.15': [LODASH_VULN.id] }, vulns: { [LODASH_VULN.id]: LODASH_VULN } }),
    });
    assert.equal(report.summary.advisories, 1);
    assert.deepEqual(report.actions[0].lockfiles, ['package-lock.json', 'tools/package-lock.json']);
    assert.equal(report.coverage.uncovered.find((u) => u.reason === 'unparsed').file, 'broken/pnpm-lock.yaml');
    assert.match(renderWatchMarkdown(report), /lockfile found but no packages could be read/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('watch: library minor releases are not reported as "behind patch"; EOL of a library still is', async () => {
  const dir = tmp();
  try {
    write(dir, 'package-lock.json', JSON.stringify({ lockfileVersion: 3, packages: { '': { name: 'x' }, 'node_modules/react': { version: '19.2.7' } } }));
    const report = await runWatch({
      root: dir, paths: ['.'], statePath: null, cacheDir: join(dir, 'c'), now: () => NOW,
      fetchImpl: fakeFetch({ eol: { react: [{ cycle: '19', eol: false, latest: '19.3.1' }] } }),
    });
    assert.equal(report.summary.lifecycle, 0);
    assert.equal(report.coverage.components.checked, 1);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('watch: SST + Lambda + Airflow repo end to end', async () => {
  const dir = tmp();
  try {
    write(dir, 'infra/stacks/db.ts', "new sst.aws.Aurora('DB', { engine: 'postgres', version: '17.9' });\nnew sst.aws.Function('Api', { handler: 'a.h', runtime: 'nodejs18.x' });\nnew sst.aws.Postgres('Other', {});\n");
    write(dir, 'airflow/Dockerfile', 'FROM apache/airflow:2.10.5\n');
    const report = await runWatch({
      root: dir, paths: ['.'], statePath: null, cacheDir: join(dir, 'c'), now: () => NOW, exposure: 'internet-facing',
      fetchImpl: fakeFetch({ eol: { ...EOL_FIXTURE, ...AIRFLOW_AND_LAMBDA_EOL } }),
    });
    const names = report.actions.map((a) => a.package.name).sort();
    assert.deepEqual(names, ['apache-airflow', 'aws-lambda']);
    const fn = report.actions.find((a) => a.package.name === 'aws-lambda');
    assert.equal(fn.upgradeTo, 'nodejs22.x');
    assert.match(fn.steps[0], /nodejs22\.x/);
    assert.equal(report.coverage.components.unresolved.length, 1);    // the unpinned Postgres
    assert.match(renderWatchMarkdown(report), /not pinned/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
