// Exposure derived from infrastructure files, and its effect on watch ranking.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { deriveExposure } from '../engine/src/exposure.mjs';
import { runWatch } from '../engine/src/watch.mjs';
import { renderWatchMarkdown } from '../engine/src/watch-render.mjs';
import { fakeFetch, LODASH_VULN } from './osv-fake.mjs';

const tmp = () => mkdtempSync(join(tmpdir(), 'airtight-exp-'));
const write = (dir, rel, text) => {
  const f = join(dir, rel);
  mkdirSync(join(f, '..'), { recursive: true });
  writeFileSync(f, text);
};
const lock = JSON.stringify({ lockfileVersion: 3, packages: { '': { name: 'x' }, 'node_modules/lodash': { version: '4.17.15' } } });
const fetchWith = () => fakeFetch({ batch: { 'lodash@4.17.15': [LODASH_VULN.id] }, vulns: { [LODASH_VULN.id]: LODASH_VULN } });

test('sst: a public load balancer, static site and open ingress are evidence; open egress is not', () => {
  const dir = tmp();
  try {
    write(dir, 'infra/stacks/lb.ts', `
const svc = new sst.aws.Service("Api", {
  loadBalancer: { public: true, ports: [{ listen: "80/http", forward: "3000/http" }] },
});
const sg = new aws.ec2.SecurityGroup("Edge", {
  ingress: [{ protocol: "tcp", fromPort: 443, toPort: 443, cidrBlocks: ["0.0.0.0/0"] }],
});
const internal = new aws.ec2.SecurityGroup("Worker", {
  egress: [{ protocol: "-1", fromPort: 0, toPort: 0, cidrBlocks: ["0.0.0.0/0"] }],
});
// public: true  (a comment, not code)
new sst.aws.StaticSite("Web", { path: "web" });
`);
    const r = deriveExposure(dir);
    assert.equal(r.level, 'internet-facing');
    assert.equal(r.source, 'derived');
    const lines = r.evidence.map((e) => `${e.line}:${e.what}`);
    assert.ok(lines.some((l) => l.startsWith('3:') && /public: true/.test(l)));
    assert.ok(lines.some((l) => l.startsWith('6:') && /ingress open/.test(l)));
    assert.ok(lines.some((l) => l.startsWith('12:') && /StaticSite/.test(l)));
    assert.equal(r.evidence.some((e) => e.line === 9 || e.line === 11), false);   // egress and the comment
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('only egress, or no infrastructure at all, is unknown, never internal', () => {
  const dir = tmp();
  try {
    write(dir, 'infra/stacks/net.ts', 'const sg = { egress: [{ cidrBlocks: ["0.0.0.0/0"] }] };\nnew sst.aws.Function("F", { handler: "a.h" });\n');
    write(dir, 'src/app.ts', "new sst.aws.StaticSite('NotInfra', {});\n");
    const r = deriveExposure(dir);
    assert.deepEqual([r.level, r.source, r.evidenceCount], ['unknown', 'none', 0]);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('terraform: a load balancer is public unless it says internal = true', () => {
  const dir = tmp();
  try {
    write(dir, 'main.tf', `
resource "aws_lb" "edge" {
  name = "edge"
}
resource "aws_lb" "private" {
  internal = true
}
resource "aws_lambda_function_url" "open" {
  authorization_type = "NONE"
}
resource "aws_lambda_function_url" "iam" {
  authorization_type = "AWS_IAM"
}
`);
    const r = deriveExposure(dir);
    assert.deepEqual(r.evidence.map((e) => `${e.line}:${e.what}`).sort(), [
      '2:aws_lb.edge is not internal',
      '8:Lambda function URL open with no authorization',
    ]);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('terraform: an internal load balancer and a closed security group are not evidence', () => {
  const dir = tmp();
  try {
    write(dir, 'variables.tf', 'variable "internal" { default = "true" }\n');
    write(dir, 'main.tf', 'resource "aws_lb" "p" {\n  internal = var.internal\n}\nresource "aws_security_group" "s" {\n  ingress {\n    from_port = 5432\n    to_port = 5432\n    protocol = "tcp"\n    cidr_blocks = ["10.0.0.0/8"]\n  }\n}\n');
    assert.equal(deriveExposure(dir).level, 'unknown');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('terraform and kubernetes public ingress comes through the correlate extractor; compose and test paths do not count', () => {
  const dir = tmp();
  try {
    write(dir, 'docker-compose.yml', 'services:\n  web:\n    image: x\n    ports:\n      - "3000:3000"\n');
    write(dir, 'infra/test/lb.tf', 'resource "aws_lb" "t" {\n  name = "t"\n}\n');
    assert.equal(deriveExposure(dir).level, 'unknown');
    write(dir, 'k8s/svc.yaml', 'apiVersion: v1\nkind: Service\nmetadata:\n  name: web\nspec:\n  type: LoadBalancer\n  ports:\n    - port: 80\n      targetPort: 8080\n');
    const r = deriveExposure(dir);
    assert.equal(r.level, 'internet-facing');
    assert.match(r.evidence[0].what, /Kubernetes/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('.airtight/assets.json declares exposure and wins over what is derived', () => {
  const dir = tmp();
  try {
    write(dir, 'infra/stacks/lb.ts', 'new sst.aws.Service("A", { loadBalancer: { public: true } });\n');
    write(dir, '.airtight/assets.json', JSON.stringify({ exposure: 'internal' }));
    const r = deriveExposure(dir);
    assert.deepEqual([r.level, r.source], ['internal', 'declared']);
    write(dir, '.airtight/assets.json', '{ not json');
    assert.equal(deriveExposure(dir).level, 'internet-facing');   // an unreadable declaration is ignored
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('watch: exposure is derived per target and changes the ranking; --exposure overrides it', async () => {
  const dir = tmp();
  try {
    write(dir, 'pub/package-lock.json', lock);
    write(dir, 'pub/infra/stacks/lb.ts', 'new sst.aws.Service("A", { loadBalancer: { public: true } });\n');
    write(dir, 'priv/package-lock.json', lock);
    const run = (extra = {}) => runWatch({
      root: dir, paths: ['pub', 'priv'], statePath: null, inventory: false, cacheDir: join(dir, 'c'), fetchImpl: fetchWith(), ...extra,
    });
    const derived = await run();
    const by = (r) => Object.fromEntries(r.actions.map((a) => [a.target, a]));
    assert.equal(derived.exposure, 'derived');
    assert.equal(by(derived).pub.exposure, 'internet-facing');
    assert.equal(by(derived).priv.exposure, 'unknown');
    assert.ok(by(derived).pub.score > by(derived).priv.score);
    assert.ok(by(derived).pub.dueDays <= by(derived).priv.dueDays);
    assert.equal(derived.targets.find((t) => t.label === 'pub').exposure.source, 'derived');
    const md = renderWatchMarkdown(derived);
    assert.match(md, /derived per target from infrastructure files/);
    assert.match(md, /\| priv \| unknown \| no public ingress found.*not the same as internal/);
    assert.match(md, /\| pub \| internet-facing \| `pub\/infra\/stacks\/lb\.ts:1`|`infra\/stacks\/lb\.ts:1`/);

    const forced = await run({ exposure: 'internal' });
    assert.equal(forced.exposure, 'internal');
    assert.deepEqual(forced.actions.map((a) => a.exposure), ['internal', 'internal']);
    assert.equal(forced.targets[0].exposure.source, 'flag');

    const off = await run({ deriveExposure: false });
    assert.deepEqual(off.actions.map((a) => a.exposure), ['unknown', 'unknown']);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('watch: a target that becomes internet-facing is reported as worsened', async () => {
  const dir = tmp();
  try {
    write(dir, 'package-lock.json', lock);
    const statePath = join(dir, 'state.json');
    const run = () => runWatch({ root: dir, paths: ['.'], statePath, inventory: false, cacheDir: join(dir, 'c'), fetchImpl: fetchWith() });
    const first = await run();
    assert.equal(first.advisories.every((i) => i.exposure === 'unknown'), true);
    write(dir, 'infra/stacks/lb.ts', 'new sst.aws.Service("A", { loadBalancer: { public: true } });\n');
    const second = await run();
    assert.ok(second.summary.worsened >= 1);
    assert.match(second.advisories[0].worsened.join(' '), /became internet-facing/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
