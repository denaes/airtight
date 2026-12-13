// Component inventory (Terraform, Dockerfiles, manifests, runtime pins) and
// lifecycle classification, plus how they flow through `watch`.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseBlocks, collectVariables, resolveAttr, stripComments } from '../engine/src/hcl.mjs';
import { extractComponents, splitImage } from '../engine/src/components.mjs';
import { classifyLifecycle, findCycle, lookupEol } from '../engine/src/eol.mjs';
import { runWatch, shouldFail } from '../engine/src/watch.mjs';
import { renderWatchMarkdown } from '../engine/src/watch-render.mjs';
import { fakeFetch, EOL_FIXTURE } from './osv-fake.mjs';

const tmp = () => mkdtempSync(join(tmpdir(), 'airtight-comp-'));
const NOW = Date.parse('2026-12-12T00:00:00Z');
const write = (dir, rel, text) => {
  const f = join(dir, rel);
  mkdirSync(join(f, '..'), { recursive: true });
  writeFileSync(f, text);
};

// ---- HCL ------------------------------------------------------------------

test('hcl: comments are dropped, line numbers survive, nested attrs are ignored', () => {
  assert.equal(stripComments('a = "x#y" # c\n/* b\nc */ d').split('\n').length, 3);
  const src = `# header
resource "aws_db_instance" "main" {
  engine = "postgres" # inline
  tags = {
    engine = "ignored"
  }
  engine_version = "15.4"
}`;
  const [b] = parseBlocks(src);
  assert.equal(b.labels.join('.'), 'aws_db_instance.main');
  assert.equal(b.line, 2);
  assert.equal(resolveAttr(b, 'engine', new Map()).values[0], 'postgres');
  assert.equal(resolveAttr(b, 'engine_version', new Map()).line, 7);
});

test('hcl: variables resolve through defaults and tfvars, and say so when they cannot', () => {
  const blocks = parseBlocks('variable "v" { default = "1.2" }\nresource "r" "x" {\n a = var.v\n b = var.missing\n c = local.z\n d = "${var.v}"\n}');
  const vars = collectVariables([blocks], ['missing = "9.9"\nother = "1"']);
  const r = blocks.find((b) => b.type === 'resource');
  assert.deepEqual(resolveAttr(r, 'a', vars).values, ['1.2']);
  assert.deepEqual(resolveAttr(r, 'b', vars).values, ['9.9']);
  assert.match(resolveAttr(r, 'c', vars).unresolved, /local\.z/);
  assert.deepEqual(resolveAttr(r, 'd', vars).values, ['1.2']);
  assert.equal(resolveAttr(r, 'nope', vars), null);
  assert.match(resolveAttr(r, 'b', new Map()).unresolved, /no default/);
});

// ---- extraction -----------------------------------------------------------

test('images: registry, library prefix, digest and tag are split correctly', () => {
  assert.deepEqual(splitImage('node:18.12-alpine'), { name: 'node', tag: '18.12-alpine' });
  assert.deepEqual(splitImage('docker.io/library/node:20'), { name: 'node', tag: '20' });
  assert.deepEqual(splitImage('public.ecr.aws/docker/library/postgres:15.4'), { name: 'postgres', tag: '15.4' });
  assert.deepEqual(splitImage('123.dkr.ecr.eu-west-1.amazonaws.com/team/api:v1'), { name: 'team/api', tag: 'v1' });
  assert.deepEqual(splitImage('node:20@sha256:' + 'a'.repeat(64)), { name: 'node', tag: '20' });
  assert.deepEqual(splitImage('localhost:5000/x'), { name: 'x', tag: null });
});

test('extracts EKS, RDS, OpenSearch, Lambda, images and runtime pins; lists what it cannot resolve', () => {
  const dir = tmp();
  try {
    write(dir, 'infra/main.tf', `
variable "pg" { default = "13.7" }
variable "os" {}
resource "aws_eks_cluster" "main" { version = "1.28" }
module "eks" {
  source          = "terraform-aws-modules/eks/aws"
  cluster_version = "1.29"
}
resource "aws_db_instance" "pg" {
  engine         = "postgres"
  engine_version = var.pg
}
resource "aws_rds_cluster" "a" {
  engine         = "aurora-postgresql"
  engine_version = "15.4"
}
resource "aws_opensearch_domain" "s" { engine_version = "OpenSearch_2.11" }
resource "aws_opensearch_domain" "u" { engine_version = var.os }
resource "aws_dynamodb_table" "t" { name = "t" }
resource "aws_lambda_function" "f" { runtime = "nodejs16.x" }
`);
    write(dir, 'infra/terraform.tfvars', 'unused = "x"\n');
    write(dir, 'app/Dockerfile', 'ARG NODE=18.12\nFROM node:${NODE}-alpine AS build\nFROM build AS final\nFROM scratch\nFROM nginx\nFROM acme/internal:3\nFROM python:${UNSET}\n');
    write(dir, 'k8s/deploy.yaml', 'spec:\n  containers:\n    - image: redis:7.0.5\n    - image: "{{ .Values.image }}"\n');
    write(dir, 'app/.nvmrc', 'v20.1.0\n');
    write(dir, 'svc/package.json', JSON.stringify({ engines: { node: '^18' } }));
    write(dir, 'node_modules/x/Dockerfile', 'FROM node:10\n');

    const r = extractComponents(dir);
    const got = r.components.map((c) => `${c.product}@${c.version} ${c.file}:${c.line}`).sort();
    assert.deepEqual(got, [
      'amazon-aurora-postgresql@15.4 infra/main.tf:15',
      'amazon-eks@1.28 infra/main.tf:4',
      'amazon-eks@1.29 infra/main.tf:7',
      'amazon-opensearch@2.11 infra/main.tf:17',
      'amazon-rds-postgresql@13.7 infra/main.tf:11',
      'aws-lambda@nodejs16.x infra/main.tf:20',
      'nodejs@18 svc/package.json:1',
      'nodejs@18.12 app/Dockerfile:2',
      'nodejs@20.1.0 app/.nvmrc:1',
      'redis@7.0.5 k8s/deploy.yaml:3',
    ]);
    const why = r.unresolved.map((u) => `${u.file}:${u.line} ${u.reason}`).join('\n');
    assert.match(why, /infra\/main\.tf:18 .*var\.os has no default/);
    assert.match(why, /app\/Dockerfile:5 no tag/);
    assert.match(why, /app\/Dockerfile:7 build arg UNSET/);
    assert.match(why, /k8s\/deploy\.yaml:4 templated/);
    assert.deepEqual(r.unmapped, ['acme/internal']);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

// ---- lifecycle ------------------------------------------------------------

test('lifecycle: end of life, extended support, ending soon, behind patch, fine', () => {
  const eks = EOL_FIXTURE['amazon-eks'];
  const node = EOL_FIXTURE.nodejs;
  const eol = classifyLifecycle('amazon-eks', '1.28', [{ ...eks[2], extendedSupport: '2026-11-26' }, ...eks.slice(0, 2)], NOW);
  assert.equal(eol.state, 'end-of-life');
  assert.equal(eol.severity, 'high');
  assert.equal(eol.target, '1.35');                      // 1.29 is itself past standard support: the target is the oldest line still supported

  const ext = classifyLifecycle('amazon-eks', '1.29', eks, NOW);
  assert.equal(ext.state, 'extended-support');
  assert.equal(ext.severity, 'medium');
  assert.match(ext.summary, /extended support until 2027-03-23/);

  assert.equal(classifyLifecycle('nodejs', '18.12', node, NOW).state, 'end-of-life');
  assert.equal(classifyLifecycle('nodejs', '20', node, NOW).state, 'ending-soon');        // 34 days
  const behind = classifyLifecycle('nodejs', '22.1.0', node, NOW);
  assert.equal(behind.state, 'behind-patch');
  assert.equal(behind.target, '22.24.0');
  assert.equal(classifyLifecycle('nodejs', '22', node, NOW), null);                       // a line, not a patch
  assert.equal(classifyLifecycle('nodejs', '22.24.0', node, NOW), null);
  assert.deepEqual(classifyLifecycle('nodejs', '99', node, NOW), { unknownCycle: true });
  assert.equal(findCycle(node, '18.12.1').cycle, '18');
  assert.equal(classifyLifecycle('amazon-opensearch', '2.19', EOL_FIXTURE['amazon-opensearch'], NOW), null);
});

test('lookupEol: 404 means unknown product, a failure means unavailable, never silently fine', async () => {
  const dir = tmp();
  try {
    const ok = await lookupEol(['nodejs', 'made-up'], { cacheDir: dir, fetchImpl: fakeFetch({ eol: EOL_FIXTURE }) });
    assert.ok(ok.cycles.has('nodejs'));
    assert.deepEqual(ok.status.unknownProducts, ['made-up']);
    assert.equal(ok.status.complete, true);

    const dir2 = tmp();
    const down = await lookupEol(['nodejs'], { cacheDir: dir2, fetchImpl: fakeFetch({ failEol: true }) });
    assert.equal(down.cycles.size, 0);
    assert.equal(down.status.complete, false);
    assert.deepEqual(down.status.unavailable, ['nodejs']);
    rmSync(dir2, { recursive: true, force: true });
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

// ---- through watch --------------------------------------------------------

function infraRepo() {
  const dir = tmp();
  write(dir, 'infra/main.tf', 'resource "aws_eks_cluster" "main" { version = "1.28" }\nresource "aws_db_instance" "pg" {\n engine = "postgres"\n engine_version = "13.7"\n}\n');
  write(dir, 'app/Dockerfile', 'FROM node:18.12\nFROM nginx:latest\n');
  return dir;
}
const run = (dir, cfg, extra = {}) => runWatch({
  root: dir, paths: ['.'], cacheDir: join(dir, '.airtight', 'cache'), statePath: null,
  now: () => NOW, fetchImpl: fakeFetch({ eol: EOL_FIXTURE, ...cfg }), ...extra,
});

test('a repo with only infrastructure files is checked, not "nothing checked"', async () => {
  const dir = infraRepo();
  try {
    const report = await run(dir, {}, { exposure: 'internet-facing' });
    assert.equal(report.coverage.checkedAnything, true);
    assert.equal(report.summary.advisories, 0);
    assert.equal(report.summary.lifecycle, 3);
    const names = report.actions.map((a) => a.package.name).sort();
    assert.deepEqual(names, ['amazon-eks', 'amazon-rds-postgresql', 'nodejs']);
    const eks = report.actions.find((a) => a.package.name === 'amazon-eks');
    assert.equal(eks.kind, 'lifecycle');
    assert.equal(eks.band, 'soon');                       // high + internet-facing: 7 days
    assert.match(eks.steps[0], /one minor version at a time up to 1\.35/);
    assert.equal(eks.lockfiles[0], 'infra/main.tf:1');
    assert.equal(report.coverage.components.unresolved.length, 1);   // nginx:latest
    assert.match(report.coverage.components.unresolved[0].reason, /latest/);

    const md = renderWatchMarkdown(report);
    assert.match(md, /3 end-of-life or outdated components/);
    assert.match(md, /not a CVE match/);
    assert.match(md, /Found but NOT checked/);
    assert.doesNotMatch(md, /NOTHING WAS CHECKED/);
    assert.equal(shouldFail(report, 'high'), true);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('an unreachable endoflife.date makes the report INCOMPLETE rather than clean', async () => {
  const dir = infraRepo();
  try {
    const report = await run(dir, { failEol: true });
    assert.equal(report.summary.lifecycle, 0);
    assert.equal(report.coverage.components.complete, false);
    const md = renderWatchMarkdown(report);
    assert.match(md, /INCOMPLETE/);
    assert.doesNotMatch(md, /No known advisories/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('lifecycle findings get the same delta treatment as CVEs', async () => {
  const dir = infraRepo();
  try {
    const state = join(dir, 'state.json');
    const r1 = await run(dir, {}, { statePath: state });
    assert.equal(r1.summary.new, 3);
    const r2 = await run(dir, {}, { statePath: state, now: () => NOW + 86400000 });
    assert.equal(r2.summary.new, 0);

    // The team upgrades Node to 22 and the finding resolves.
    write(dir, 'app/Dockerfile', 'FROM node:22.24.0\n');
    const r3 = await run(dir, {}, { statePath: state, now: () => NOW + 2 * 86400000 });
    assert.equal(r3.summary.resolved, 1);
    assert.equal(r3.delta.resolved[0].package.name, 'nodejs');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('--no-components style opt-out skips the inventory entirely', async () => {
  const dir = infraRepo();
  try {
    const f = fakeFetch({ eol: EOL_FIXTURE });
    const report = await runWatch({ root: dir, paths: ['.'], statePath: null, inventory: false, cacheDir: join(dir, 'c'), fetchImpl: f });
    assert.equal(report.summary.lifecycle, 0);
    assert.equal(report.coverage.components.enabled, false);
    assert.equal((f.calls.eol || []).length, 0);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('the lifecycle lookup sends only product names, never repo contents', async () => {
  const dir = infraRepo();
  try {
    const f = fakeFetch({ eol: EOL_FIXTURE });
    await runWatch({ root: dir, paths: ['.'], statePath: null, cacheDir: join(dir, 'c'), fetchImpl: f, now: () => NOW });
    assert.deepEqual([...f.calls.eol].sort(), ['amazon-eks', 'amazon-rds-postgresql', 'nodejs']);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
