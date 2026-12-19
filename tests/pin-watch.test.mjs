// Tests for Terraform provider/module and GitHub Actions pin hygiene scanner.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { scanPins } from '../engine/src/pin-watch.mjs';
import { runWatch } from '../engine/src/watch.mjs';
import { renderWatchMarkdown } from '../engine/src/watch-render.mjs';
import { fakeFetch } from './osv-fake.mjs';

const tmp = () => mkdtempSync(join(tmpdir(), 'airtight-pins-'));

test('scanPins flags unpinned Terraform providers, modules, missing lockfile, and mutable GH Actions', () => {
  const dir = tmp();
  try {
    mkdirSync(join(dir, '.github', 'workflows'), { recursive: true });
    writeFileSync(join(dir, 'main.tf'), `
terraform {
  required_providers {
    aws = {
      source = "hashicorp/aws"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
    null = {
      source  = "hashicorp/null"
      version = ">= 3.0"
    }
  }
}

module "local" {
  source = "./modules/local"
}

module "reg_unpinned" {
  source = "terraform-aws-modules/vpc/aws"
}

module "reg_pinned" {
  source  = "terraform-aws-modules/eks/aws"
  version = "20.0.0"
}

module "git_mutable" {
  source = "git::https://github.com/acme/tf-net.git?ref=main"
}

module "git_sha" {
  source = "git::https://github.com/acme/tf-net.git?ref=b4ffde65f46336ab88eb53be808477a3936bae11"
}
`);
    writeFileSync(join(dir, '.github', 'workflows', 'ci.yml'), `
name: ci
on: [push]
jobs:
  reusable:
    uses: acme/templates/.github/workflows/build.yml@main
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: some-vendor/deploy@v2
      - uses: pinned/action@b4ffde65f46336ab88eb53be808477a3936bae11
`);

    const res = scanPins(dir);
    assert.equal(res.coverage.providers, 3);
    assert.equal(res.coverage.modules, 4);
    assert.equal(res.coverage.actions, 4);

    const byKey = new Set(res.findings.map((f) => `${f.kind}:${f.name}:${f.issue}`));
    assert.ok(byKey.has('terraform-provider:aws:missing-version'));
    assert.ok(byKey.has('terraform-provider:null:unbounded-version'));
    assert.ok(byKey.has('terraform-provider:.terraform.lock.hcl:missing-lockfile'));
    assert.ok(byKey.has('terraform-module:reg_unpinned:missing-version'));
    assert.ok(byKey.has('terraform-module:git_mutable:mutable-git-ref'));
    assert.ok(byKey.has('github-workflow:reusable:mutable-ref'));
    assert.ok(byKey.has('github-action:actions/checkout:mutable-ref'));
    assert.ok(byKey.has('github-action:some-vendor/deploy:mutable-ref'));

    assert.ok(!byKey.has('terraform-provider:random:missing-version'));
    assert.ok(!byKey.has('terraform-module:reg_pinned:missing-version'));
    assert.ok(!byKey.has('terraform-module:git_sha:mutable-git-ref'));
    assert.ok(!byKey.has('github-action:pinned/action:mutable-ref'));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('runWatch integrates pin hygiene and supports pins: false opt-out', async () => {
  const dir = tmp();
  try {
    mkdirSync(join(dir, '.github', 'workflows'), { recursive: true });
    writeFileSync(join(dir, '.github', 'workflows', 'ci.yml'), `
name: ci
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: vendor/scan@main
`);
    const report = await runWatch({
      root: dir, paths: ['.'], statePath: null, inventory: false, reachability: false,
      cacheDir: join(dir, 'c'), fetchImpl: fakeFetch({}),
    });
    assert.equal(report.summary.pinIssues, 1);
    assert.equal(report.coverage.pins.enabled, true);
    assert.match(renderWatchMarkdown(report), /Pin hygiene: Terraform & GitHub Actions/);

    const off = await runWatch({
      root: dir, paths: ['.'], statePath: null, inventory: false, reachability: false, pins: false,
      cacheDir: join(dir, 'c'), fetchImpl: fakeFetch({}),
    });
    assert.equal(off.summary.pinIssues, 0);
    assert.equal(off.coverage.pins.enabled, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
