#!/usr/bin/env node
// Run airtight against real repositories and report the numbers.
//
// Three kinds of repository, because they answer different questions:
//   vulnerable  does it find what is there?
//   clean       does it stay quiet on maintained production code/modules?
//   sample      large multi-author example collections (informational; excluded
//               from the clean P0 gate because samples routinely omit hardening)
//
// Three suites:
//   app         web applications, APIs, libraries, and HTTP services
//   infra       Terraform, Kubernetes, Helm, and container configurations
//   ai          MCP servers and AI/LLM agent targets
//
// Usage:
//   node scripts/benchmark.mjs                    # clone if needed, scan all suites, report
//   node scripts/benchmark.mjs --suite=infra      # run infrastructure suite only
//   node scripts/benchmark.mjs --suite=app        # run application suite only
//   node scripts/benchmark.mjs --suite=ai         # run AI/MCP suite only
//   node scripts/benchmark.mjs --write-reports    # write docs/benchmarks/<repo>.md + index
//   node scripts/benchmark.mjs --json             # output benchmark report as JSON
//   node scripts/benchmark.mjs --clean            # remove cached clones before running

import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, openSync, closeSync, readFileSync, writeFileSync, unlinkSync, rmSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const WORK = join(tmpdir(), 'airtight-benchmark');
const REPORTS_DIR = join(ROOT, 'docs', 'benchmarks');
const VERSION = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')).version;

const REPOS = [
  // Application code benchmarks — vulnerable
  { repo: 'OWASP/NodeGoat', kind: 'vulnerable', suite: 'app', note: 'OWASP teaching app, intentionally vulnerable' },
  { repo: 'juice-shop/juice-shop', kind: 'vulnerable', suite: 'app', note: 'OWASP flagship modern vulnerable web app' },
  { repo: 'OWASP/crAPI', kind: 'vulnerable', suite: 'app', note: 'OWASP modern microservice API security benchmark (Go/Python/Node)' },
  { repo: 'adeyosemanputra/pygoat', kind: 'vulnerable', suite: 'app', note: 'OWASP vulnerable Python/Django web application' },
  { repo: 'WebGoat/WebGoat', kind: 'vulnerable', suite: 'app', note: 'OWASP vulnerable Java/Spring Boot web application' },
  { repo: 'digininja/DVWA', kind: 'vulnerable', suite: 'app', note: 'Damn Vulnerable Web Application (PHP/MySQL)' },

  // Application code benchmarks — clean
  { repo: 'fastify/fastify', kind: 'clean', suite: 'app', note: 'actively maintained Node.js HTTP framework' },
  { repo: 'expressjs/express', kind: 'clean', suite: 'app', note: 'actively maintained Node.js HTTP framework' },
  { repo: 'nestjs/typescript-starter', kind: 'clean', suite: 'app', note: 'official NestJS TypeScript starter template' },
  { repo: 'nuxt/starter', kind: 'clean', suite: 'app', note: 'official Nuxt 3 starter template' },
  { repo: 'gin-gonic/gin', kind: 'clean', suite: 'app', note: 'high-performance Go web framework' },
  { repo: 'pallets/flask', kind: 'clean', suite: 'app', expectedP0: 1, note: 'actively maintained Python web framework (1 triaged P0: default Config DEBUG = True)' },
  { repo: 'psf/requests', kind: 'clean', suite: 'app', note: 'actively maintained Python HTTP client' },
  { repo: 'fastapi/full-stack-fastapi-template', kind: 'clean', suite: 'app', expectedP0: 1, note: 'official FastAPI + TS + Docker full-stack template (1 triaged P0: Traefik docker.sock mount)' },
  { repo: 'spring-projects/spring-petclinic', kind: 'clean', suite: 'app', note: 'official Spring Boot reference application (Java)' },
  { repo: 'jasontaylordev/CleanArchitecture', kind: 'clean', suite: 'app', note: 'popular .NET Clean Architecture solution template' },
  { repo: 'tokio-rs/axum', kind: 'clean', suite: 'app', expectedP0: 6, note: 'idiomatic async Rust web framework (6 triaged P0: example self_signed_certs/key.pem)' },
  { repo: 'laravel/laravel', kind: 'clean', suite: 'app', note: 'official Laravel PHP application skeleton' },

  // AI / MCP benchmarks — vulnerable
  { repo: 'harishsg993010/damn-vulnerable-MCP-server', kind: 'vulnerable', suite: 'ai', note: 'Damn Vulnerable MCP Server (15 MCP attack challenges)' },
  { repo: 'beejak/Vulnerable-MCP-Server', kind: 'vulnerable', suite: 'ai', note: 'Intentionally vulnerable MCP server (tool poisoning, shadowing, authz)' },

  // Infrastructure & container benchmarks
  { repo: 'bridgecrewio/terragoat', kind: 'vulnerable', suite: 'infra', note: 'Bridgecrew vulnerable Terraform benchmark' },
  { repo: 'bridgecrewio/k8sgoat', kind: 'vulnerable', suite: 'infra', note: 'Kubernetes intentionally vulnerable benchmark scenarios' },
  { repo: 'terraform-aws-modules/terraform-aws-vpc', kind: 'clean', suite: 'infra', note: 'standard AWS VPC Terraform module' },
  { repo: 'helm/examples', kind: 'clean', suite: 'infra', note: 'official Helm chart examples and templates' },
  { repo: 'aws-samples/serverless-patterns', kind: 'sample', suite: 'infra', note: '12k-file community SAM/CFN sample collection (informational; samples intentionally omit hardening)' },
];

const REPO_URL_OVERRIDES = {
  'bridgecrewio/k8sgoat': [
    'https://github.com/bridgecrewio/k8sgoat.git',
    'https://github.com/bridgecrewio/kubernetes-goattest.git',
    'https://github.com/madhuakula/kubernetes-goat.git',
  ],
};

const slugOf = (repo) => repo.replace(/\//g, '--').replace(/[^A-Za-z0-9._-]/g, '-');
const cell = (s) => String(s ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');

function clone(repo, forceClean = false) {
  const dir = join(WORK, slugOf(repo));
  if (forceClean && existsSync(dir)) {
    try { rmSync(dir, { recursive: true, force: true }); } catch {}
  }
  if (existsSync(dir)) return dir;
  mkdirSync(WORK, { recursive: true });

  const urls = REPO_URL_OVERRIDES[repo] ?? [`https://github.com/${repo}.git`];
  for (const url of urls) {
    const r = spawnSync('git', ['clone', '-q', '--depth', '1', url, dir], {
      encoding: 'utf8',
      timeout: 120_000,
    });
    if (r.status === 0) return dir;
    try { rmSync(dir, { recursive: true, force: true }); } catch {}
  }
  console.error(`benchmark: could not clone ${repo}`);
  return null;
}

function scan(dir, { offline = true } = {}) {
  const tmpOut = join(WORK, `scan-${Date.now()}-${Math.random().toString(36).slice(2)}.json`);
  const fd = openSync(tmpOut, 'w');
  try {
    const args = [join(ROOT, 'engine/src/cli.mjs'), 'detect', '--no-config', '--json'];
    if (offline) args.push('--offline');
    args.push('.');
    spawnSync(process.execPath, args, {
      cwd: dir,
      stdio: ['ignore', fd, 'pipe'],
      maxBuffer: 64 * 1024 * 1024,
      timeout: 120_000,
      env: { ...process.env, AIRTIGHT_RULES: join(ROOT, 'engine/build/rules.json') },
    });
    closeSync(fd);
    const content = readFileSync(tmpOut, 'utf8');
    return JSON.parse(content);
  } catch {
    try { closeSync(fd); } catch {}
    return null;
  } finally {
    try { unlinkSync(tmpOut); } catch {}
  }
}

function gitHead(dir) {
  const r = spawnSync('git', ['rev-parse', '--short', 'HEAD'], { cwd: dir, encoding: 'utf8' });
  return r.status === 0 ? r.stdout.trim() : 'unknown';
}

function renderRepoReport(r, runDate) {
  const lines = [
    `# Benchmark: \`${r.repo}\``,
    '',
    `[← All benchmark reports](README.md) · [Benchmark overview](../benchmark.md)`,
    '',
    `| Field | Value |`,
    `|---|---|`,
    `| Repository | [\`${r.repo}\`](https://github.com/${r.repo}) |`,
    `| Commit | \`${r.commit}\` |`,
    `| Suite | \`${r.suite}\` |`,
    `| Kind | \`${r.kind}\` |`,
    `| Note | ${cell(r.note)} |`,
    `| Airtight version | \`v${VERSION}\` |`,
    `| Scan date | ${runDate} |`,
    `| Scan mode | \`detect --no-config --offline --json .\` (static deterministic rules) |`,
    `| Files scanned | ${r.files} |`,
    `| Total findings | ${r.total} |`,
    `| Priorities | P0: **${r.pri.P0 ?? 0}** · P1: ${r.pri.P1 ?? 0} · P2: ${r.pri.P2 ?? 0} · P3: ${r.pri.P3 ?? 0} |`,
    '',
  ];

  // Pack breakdown
  if (r.packs.size > 0) {
    lines.push('## Findings by pack', '', '| Pack | Count |', '|---|---:|');
    for (const [pack, n] of [...r.packs].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))) {
      lines.push(`| \`${pack}\` | ${n} |`);
    }
    lines.push('');
  }

  // Rule breakdown
  lines.push('## Findings by rule', '');
  if (r.rules.size === 0) {
    lines.push('_No deterministic findings reported._', '');
  } else {
    lines.push('| Rule | Count | Highest priority |', '|---|---:|---|');
    const ruleRows = [...r.rules].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
    for (const [rule, n] of ruleRows) {
      lines.push(`| \`${rule}\` | ${n} | ${r.rulePri.get(rule) || '-'} |`);
    }
    lines.push('');
  }

  // Sample P0/P1 findings for quick triage without dumping thousands of lines
  const pOrder = { P0: 0, P1: 1, P2: 2, P3: 3 };
  const topFindings = [...r.findings]
    .sort((a, b) => (pOrder[a.priority] ?? 9) - (pOrder[b.priority] ?? 9) || String(a.rule).localeCompare(String(b.rule)) || String(a.file).localeCompare(String(b.file)))
    .slice(0, 25);

  lines.push('## Sample top findings (up to 25)', '');
  if (topFindings.length === 0) {
    lines.push('_None._', '');
  } else {
    lines.push('| Priority | Rule | Location | Message |', '|---|---|---|---|');
    for (const f of topFindings) {
      lines.push(`| ${f.priority} | \`${f.rule}\` | \`${cell(f.file)}:${f.line}\` | ${cell(f.message)} |`);
    }
    lines.push('');
  }

  return `${lines.join('\n')}\n`;
}

function renderIndex(rows, skipped, runDate) {
  const clean = rows.filter((r) => r.kind === 'clean');
  const vuln = rows.filter((r) => r.kind === 'vulnerable');
  const samples = rows.filter((r) => r.kind === 'sample');
  const cleanP0 = clean.reduce((n, r) => n + (r.pri.P0 ?? 0), 0);
  const cleanTotal = clean.reduce((n, r) => n + r.total, 0);
  const vulnTotal = vuln.reduce((n, r) => n + r.total, 0);

  const lines = [
    '# Per-Repository Benchmark Reports',
    '',
    `Generated by \`node scripts/benchmark.mjs --write-reports\` with **airtight \`v${VERSION}\`** on ${runDate}.`,
    'All runs use `detect --no-config --offline --json .` so results measure deterministic static rules reproducibly without network variance.',
    '',
    '| Summary | Count |',
    '|---|---:|',
    `| Repositories scanned | ${rows.length} |`,
    `| Clean repos | ${clean.length} (${cleanTotal} findings, **${cleanP0} at P0**) |`,
    `| Vulnerable repos | ${vuln.length} (${vulnTotal} findings) |`,
    `| Sample collections (informational) | ${samples.length} |`,
    '',
    '| Repository | Suite | Kind | Files | Findings | P0 | P1 | P2 | P3 | Report |',
    '|---|---|---|---:|---:|---:|---:|---:|---:|---|',
  ];

  for (const r of rows) {
    const file = `${slugOf(r.repo)}.md`;
    lines.push(`| \`${r.repo}\` | ${r.suite} | ${r.kind} | ${r.files} | ${r.total} | ${r.pri.P0 ?? 0} | ${r.pri.P1 ?? 0} | ${r.pri.P2 ?? 0} | ${r.pri.P3 ?? 0} | [report](${file}) |`);
  }

  if (skipped.length > 0) {
    lines.push('', '## Skipped (clone or scan failed)', '');
    for (const s of skipped) lines.push(`- \`${s.repo}\`: ${s.reason}`);
  }
  lines.push('');
  return `${lines.join('\n')}\n`;
}

function main() {
  const args = process.argv.slice(2);
  const suiteArg = args.find((a) => a.startsWith('--suite='))?.split('=')[1];
  const appOnly = args.includes('--app') || suiteArg === 'app';
  const infraOnly = args.includes('--infra') || suiteArg === 'infra';
  const aiOnly = args.includes('--ai') || suiteArg === 'ai';
  const forceClean = args.includes('--clean');
  const asJson = args.includes('--json');
  const writeReports = args.includes('--write-reports');
  const online = args.includes('--online');

  const selectedRepos = REPOS.filter((r) => {
    if (appOnly) return r.suite === 'app';
    if (infraOnly) return r.suite === 'infra';
    if (aiOnly) return r.suite === 'ai';
    return true;
  });

  const runDate = new Date().toISOString().slice(0, 10);
  const rows = [];
  const skipped = [];

  for (const { repo, kind, suite, note, expectedP0 = 0 } of selectedRepos) {
    const dir = clone(repo, forceClean);
    if (!dir) {
      skipped.push({ repo, reason: 'clone failed' });
      continue;
    }
    const result = scan(dir, { offline: !online });
    if (!result) {
      console.error(`benchmark: scan failed for ${repo}`);
      skipped.push({ repo, reason: 'scan failed' });
      continue;
    }

    const pri = {};
    const rules = new Map();
    const rulePri = new Map();
    const packs = new Map();
    const pOrder = { P0: 0, P1: 1, P2: 2, P3: 3 };

    for (const f of result.findings) {
      pri[f.priority] = (pri[f.priority] ?? 0) + 1;
      rules.set(f.rule, (rules.get(f.rule) ?? 0) + 1);
      const pack = String(f.rule).split('/')[0];
      packs.set(pack, (packs.get(pack) ?? 0) + 1);
      const prev = rulePri.get(f.rule);
      if (!prev || (pOrder[f.priority] ?? 9) < (pOrder[prev] ?? 9)) {
        rulePri.set(f.rule, f.priority);
      }
    }

    rows.push({
      repo,
      commit: gitHead(dir),
      kind,
      suite,
      note,
      expectedP0,
      files: result.filesScanned ?? 0,
      total: result.findings.length,
      pri,
      rules,
      rulePri,
      packs,
      findings: result.findings,
    });
  }

  if (writeReports) {
    mkdirSync(REPORTS_DIR, { recursive: true });
    for (const r of rows) {
      writeFileSync(join(REPORTS_DIR, `${slugOf(r.repo)}.md`), renderRepoReport(r, runDate), 'utf8');
    }
    writeFileSync(join(REPORTS_DIR, 'README.md'), renderIndex(rows, skipped, runDate), 'utf8');
    console.error(`benchmark: wrote ${rows.length} report(s) + index to docs/benchmarks/`);
  }

  const clean = rows.filter((r) => r.kind === 'clean');
  const regressions = clean.filter((r) => (r.pri.P0 ?? 0) > (r.expectedP0 ?? 0));

  if (asJson) {
    const jsonOutput = rows.map((r) => ({
      repo: r.repo,
      commit: r.commit,
      kind: r.kind,
      suite: r.suite,
      note: r.note,
      files: r.files,
      findings: r.total,
      priorities: r.pri,
      expectedP0: r.expectedP0 ?? 0,
      p0Regression: r.kind === 'clean' && (r.pri.P0 ?? 0) > (r.expectedP0 ?? 0),
      rules: Object.fromEntries(r.rules),
    }));
    console.log(JSON.stringify(jsonOutput, null, 2));
    return regressions.length === 0 ? 0 : 2;
  }

  console.log('# airtight benchmark\n');
  console.log('| Repository | Suite | Kind | Files | Findings | P0 | P1 | P2 | P3 |');
  console.log('|---|---|---|---:|---:|---:|---:|---:|---:|');
  for (const r of rows) {
    console.log(`| ${r.repo} | ${r.suite} | ${r.kind} | ${r.files} | ${r.total} | `
      + `${r.pri.P0 ?? 0} | ${r.pri.P1 ?? 0} | ${r.pri.P2 ?? 0} | ${r.pri.P3 ?? 0} |`);
  }

  const cleanP0 = clean.reduce((n, r) => n + (r.pri.P0 ?? 0), 0);
  const expectedCleanP0 = clean.reduce((n, r) => n + (r.expectedP0 ?? 0), 0);
  const cleanTotal = clean.reduce((n, r) => n + r.total, 0);
  console.log(`\nClean repositories: ${cleanTotal} findings, ${cleanP0} at P0 (triaged baseline: ${expectedCleanP0}, regressions: ${regressions.length}).`);
  if (regressions.length > 0) {
    console.log(`Regressions: ${regressions.map((r) => `${r.repo} (${r.pri.P0 ?? 0} > ${r.expectedP0 ?? 0})`).join(', ')}`);
  }

  if (skipped.length > 0) {
    console.log(`\nSkipped (${skipped.length}): ${skipped.map((s) => `${s.repo} (${s.reason})`).join(', ')}`);
  }

  // Exit non-zero only when a clean repository exceeds its triaged P0 baseline.
  return regressions.length === 0 ? 0 : 2;
}

process.exit(main());
