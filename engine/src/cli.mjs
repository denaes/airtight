#!/usr/bin/env node
// airtight engine entry point.
//
// Exit codes are the contract, because CI and the edit hook both read them:
//   0  clean
//   1  the engine itself failed
//   2  findings present, or a control is failing
//
// Every verb returns a code; nothing here calls process.exit except main, so
// the engine stays testable in-process.

import { execFileSync } from 'node:child_process';
import { readFileSync, realpathSync, statSync, readdirSync, existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { compileAll, immediateTier } from './rules.mjs';
import { collectTargets, scanFiles } from './scan.mjs';
import { loadConfig, buildFilter, loadCustomRules, applySeverityOverrides } from './config.mjs';
import { renderJson, renderText, renderCompact } from './render.mjs';
import { renderSarif } from './render-sarif.mjs';
import { generateCycloneDx } from './sbom.mjs';
import { generateAttackSurfaceMap } from './map.mjs';
import { correlateAttackSurface } from './correlate.mjs';
import { applyFixes, FIXERS } from './fix.mjs';
import { runMcpServer } from './mcp.mjs';
import { detectLockfilesIn, parseLockfile } from './lockfile.mjs';
import { lookupAdvisories, DEFAULT_TIMEOUT_MS } from './osv.mjs';
import * as store from './store.mjs';
import { buildContext } from './context.mjs';
import { runHook, readStdin } from './hook.mjs';
import * as hooks from './hooks-admin.mjs';
import { loadControls, verifyControls, frameworkCoverage, frameworksIn, exportControls } from './controls.mjs';
import { evaluateGuard } from './guard.mjs';
import { runLspServer } from './lsp.mjs';
import { scanWorkspaceShield } from './shield.mjs';
import { compileDashboardData, renderTerminalDashboard } from './dashboard.mjs';
import { scanDiff, renderPrComments } from './diff.mjs';
import { buildSecurityGuide, renderGuideText, renderGuideCompact } from './guide.mjs';
import { verifyReportCitations } from './verify-report.mjs';
import { runWatch, shouldFail, FAIL_ON, DEFAULT_STATE_PATH } from './watch.mjs';
import { renderWatchMarkdown, renderWatchJson, renderWatchText } from './watch-render.mjs';
import { vetTarget, inventoryShadowAi, renderVetText, renderVetCompact, renderInventoryText } from './vet.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
export const VERSION = '0.16.0';

const USAGE = `airtight ${VERSION} — deterministic security rule engine

  airtight detect [paths...]        scan for security findings (default: .)
  airtight watch [paths...]         dependency advisories, ranked, with action items and delta
  airtight diff [paths...]          scan only uncommitted/staged git diff hunks
  airtight guide [topic...]         pre-edit security invariants for a task/stack
  airtight rules                    list loaded rules
  airtight fix [paths...]           preview or apply automated surgical fixes
  airtight map [paths...]           map HTTP entry points and nearby sinks
  airtight correlate [paths...]     correlate IaC exposure with application sinks
  airtight mcp                      start Model Context Protocol (MCP) stdio server
  airtight findings <sub>           sync | list | accept | overdue | export
  airtight verify-report [file]     verify file:line citations in a review report
  airtight controls <sub>           verify | coverage | export
  airtight guard <tool> [args...]   evaluate agent tool call safety in real time
  airtight shield [paths...]        scan context & documentation for prompt poisoning
  airtight vet [path]               vet MCP servers, skills, and plugins before install
  airtight dashboard                render interactive posture & attack surface dashboard
  airtight lsp                      start Language Server Protocol (LSP 3.17) stdio server
  airtight context                  project truth and session directives
  airtight sbom [paths...]          generate CycloneDX 1.5 SBOM from lockfiles
  airtight hook                     edit-hook entry point (reads stdin)
  airtight hooks <sub>              on | off | status | ignore-rule | ignore-file | ignore-value
  airtight engine-probe             launcher handshake

Options
  --format <type>        output format: text, json, sarif, compact (default: text)
  --json                 machine-readable output (alias for --format json)
  --compact, --agent     token-optimized 1-line-per-finding output for AI agents
  --staged               restrict diff scan to staged git index changes
  --ref <git-ref>        diff against a specific git ref (for airtight diff)
  --base <branch>        three-dot PR merge-base diff (<base>...HEAD)
  --verify-tests <cmd>   run test command after fix and roll back on failure
  --stack <framework>    target framework for airtight guide (e.g. express, nextjs, fastapi)
  --dry-run              preview unified diffs without modifying files
  --rule <id>            restrict fix to a specific rule
  --with-exposure        annotate route discovery with IaC exposure
  --correlate            elevate findings on internet-facing routes to critical
  --tier immediate       only the rules the edit hook may interrupt on
  --pack <name>          restrict to one rule pack (repeatable)
  --count-by-pack        display rule counts broken down by pack
  --baseline <path>      report only findings not present in baseline file
  --since <git-ref>      limit scan to files modified since git-ref
  --no-config            ignore .airtight/config.json suppressions
  --offline              no network: answer from the advisory cache, and say so
  --require-advisories   exit 1 if advisories could not be fully checked
  --osv-timeout <ms>     per-request timeout for advisory lookups (default 15000)
  --component <e:n@v>    (watch) a component to check, e.g. npm:lodash@4.17.15 (repeatable)
  --sbom <file>          (watch) CycloneDX SBOM to check (repeatable)
  --exposure <kind>      (watch) internet-facing | internal | unknown. Overrides the per-repo
                         exposure otherwise derived from infrastructure files
  --state <file>         (watch) previous-run state (default .airtight/watch-state.json)
  --no-state             (watch) do not read or write state
  --no-components        (watch) skip the runtime/image/Terraform end-of-life checks
  --no-reachability      (watch) skip static import-level reachability tagging
  --no-pins              (watch) skip Terraform provider/module and GitHub Actions pin checks
  --inventory            (vet) inventory shadow-AI, MCP, and agent configs
  --home                 (vet --inventory) also inspect standard user-level agent config paths
  --fail-on <policy>     (watch) none|any|new|overdue|kev|critical|high|medium|low
  --out <file>           (watch) write the report to a file
  --max-age <hours>      (watch) reuse cached advisory data younger than this (default 6)
  --status <status>      filter findings by status
  --framework <name>     project controls onto one compliance framework
  --reason <text>        required when waiving a finding
  --file <glob>          scope a value waiver to paths (repeatable)
  --fingerprint <hex>    waive a redacted finding by its fingerprint
`;

function checkStaleRules(bundlePath) {
  try {
    const rulesDir = join(HERE, '..', 'rules');
    if (!existsSync(rulesDir)) return;
    const bundleStat = statSync(bundlePath);
    const yamlFiles = readdirSync(rulesDir).filter((f) => f.endsWith('.yaml') || f.endsWith('.yml'));
    for (const f of yamlFiles) {
      const yamlStat = statSync(join(rulesDir, f));
      if (yamlStat.mtimeMs > bundleStat.mtimeMs) {
        process.stderr.write(
          `[airtight warning] rule source 'engine/rules/${f}' is newer than compiled bundle '${bundlePath}'. Run: npm run build:rules\n`
        );
        break;
      }
    }
  } catch {
    // Fail open on stat errors
  }
}

function loadRules(env) {
  const candidates = [
    env.AIRTIGHT_RULES,
    join(HERE, '..', 'rules.json'),
    join(HERE, '..', 'build', 'rules.json'),
  ].filter(Boolean);

  for (const path of candidates) {
    try {
      const data = JSON.parse(readFileSync(path, 'utf8'));
      checkStaleRules(path);
      return compileAll(data);
    } catch (err) {
      if (err?.code !== 'ENOENT') throw err;
    }
  }
  throw new Error(`no compiled rule bundle found (looked in: ${candidates.join(', ')}). Run: npm run build:rules`);
}

const FLAGS_WITH_VALUES = new Set([
  '--tier', '--pack', '--status', '--framework', '--reason', '--approver',
  '--expires', '--fingerprint', '--baseline', '--since', '--format', '--rule',
  '--ref', '--base', '--stack', '--verify-tests', '--osv-timeout',
  '--exposure', '--out', '--state', '--fail-on', '--max-age',
]);

function getChangedFilesSince(root, ref) {
  try {
    const diffOut = execFileSync('git', ['diff', '--name-only', '--diff-filter=ACMR', ref], {
      cwd: root,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const untrackedOut = execFileSync('git', ['ls-files', '--others', '--exclude-standard'], {
      cwd: root,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const set = new Set(
      `${diffOut}\n${untrackedOut}`
        .split('\n')
        .map((l) => l.trim())
        .filter(Boolean)
        .map((p) => resolve(root, p))
        // Tool state is never scan input; directory walks skip it, so this must too.
        .filter((p) => !p.startsWith(join(root, '.airtight') + '/'))
        .filter((p) => {
          try { return statSync(p).isFile(); } catch { return false; }
        })
    );
    return [...set];
  } catch (err) {
    const msg = err.stderr ? err.stderr.toString().trim() : err.message;
    throw new Error(`git diff failed for --since "${ref}": ${msg}`);
  }
}

function parseArgs(argv) {
  const opts = { json: false, compact: false, format: null, tier: null, packs: [], useConfig: true, paths: [], flags: {} };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--json') { opts.json = true; opts.format = 'json'; }
    else if (a === '--compact' || a === '--agent') { opts.compact = true; opts.format = opts.format || 'compact'; }
    else if (a === '--format') {
      opts.format = argv[++i];
      if (opts.format === 'compact') opts.compact = true;
      if (opts.format === 'json') opts.json = true;
    }
    else if (a === '--staged' || a === '--cached') opts.flags.staged = true;
    else if (a === '--sanitize' || a === '--clean') opts.flags.sanitize = true;
    else if (a === '--no-config') opts.useConfig = false;
    else if (a === '--dry-run') opts.flags['dry-run'] = true;
    else if (a === '--pack') opts.packs.push(argv[++i]);
    else if (a === '--count-by-pack') opts.flags['count-by-pack'] = true;
    else if (a === '--with-exposure') opts.flags['with-exposure'] = true;
    else if (a === '--correlate') opts.flags['correlate'] = true;
    else if (a === '--offline') opts.flags.offline = true;
    else if (a === '--no-state') opts.flags['no-state'] = true;
    else if (a === '--no-enrich') opts.flags['no-enrich'] = true;
    else if (a === '--no-components') opts.flags['no-components'] = true;
    else if (a === '--no-reachability') opts.flags['no-reachability'] = true;
    else if (a === '--no-pins') opts.flags['no-pins'] = true;
    else if (a === '--inventory') opts.flags.inventory = true;
    else if (a === '--home') opts.flags.home = true;
    else if (a === '--component') (opts.components ??= []).push(argv[++i]);
    else if (a === '--sbom') (opts.sboms ??= []).push(argv[++i]);
    else if (a === '--require-advisories') opts.flags['require-advisories'] = true;
    else if (a === '--file') (opts.files ??= []).push(argv[++i]);
    else if (a === '--tier') opts.tier = argv[++i];
    else if (FLAGS_WITH_VALUES.has(a)) opts.flags[a.slice(2)] = argv[++i];
    else if (a.startsWith('--')) throw new Error(`unknown option: ${a}`);
    else opts.paths.push(a);
  }
  return opts;
}

/** One scan, shared by detect, findings sync, and controls verify. */
async function runScan(opts, env, { defaultPaths = ['.'] } = {}) {
  const root = process.cwd();
  let rules = loadRules(env);

  const config = opts.useConfig ? loadConfig(root) : { detector: {} };
  const isSuppressed = opts.useConfig ? buildFilter(config) : null;

  if (opts.useConfig && config.rulePaths?.length > 0) {
    try {
      const customRules = loadCustomRules(root, config);
      rules = [...rules, ...customRules];
    } catch (err) {
      process.stderr.write(`[airtight warning] loading custom rulePaths failed: ${err.message}\n`);
    }
  }

  const allRuleIds = new Set(rules.map((r) => r.id));

  if (opts.tier === 'immediate') rules = immediateTier(rules);
  if (opts.packs.length) rules = rules.filter((r) => opts.packs.includes(r.pack));

  let files;
  if (opts.flags.since) {
    const changed = getChangedFilesSince(root, opts.flags.since);
    if (opts.paths.length) {
      const targetPaths = opts.paths.map((p) => resolve(root, p));
      files = changed.filter((f) => targetPaths.some((t) => f === t || f.startsWith(t.endsWith('/') ? t : `${t}/`)));
    } else {
      files = changed;
    }
  } else {
    const paths = opts.paths.length ? opts.paths : defaultPaths;
    files = collectTargets(root, paths.map((p) => resolve(root, p)));
  }

  const scanned = scanFiles({ root, files, rules, config, isSuppressed });
  let findings = scanned.findings;

  let advisoryCoverage = null;
  if (opts.tier !== 'immediate' && (!opts.packs.length || opts.packs.includes('dep'))) {
    // --since means "what changed": only lockfiles in the changed set count.
    const lockfiles = opts.flags.since
      ? detectLockfilesIn(files, root)
      : detectLockfilesIn(opts.paths.length ? opts.paths : defaultPaths, root);
    const allDeps = [];
    for (const lf of lockfiles) {
      try {
        const content = readFileSync(lf, 'utf8');
        const parsed = parseLockfile(lf, content);
        if (parsed?.dependencies?.length) {
          allDeps.push(...parsed.dependencies);
        }
      } catch {}
    }
    if (lockfiles.length > 0 && allDeps.length === 0) {
      advisoryCoverage = {
        source: 'osv', total: 0, checked: 0, fresh: 0, stale: 0, unchecked: 0, detailsMissing: 0,
        offline: false, complete: false, oldestFetchedAt: null, lockfiles: lockfiles.length,
        errors: ['lockfile(s) found but no packages could be read from them'],
      };
    }
    if (allDeps.length > 0) {
      try {
        const timeoutMs = Number(opts.flags['osv-timeout']) || DEFAULT_TIMEOUT_MS;
        const { advisories, coverage } = await lookupAdvisories(allDeps, {
          cacheDir: join(root, '.airtight', 'cache', 'osv.json'),
          offline: Boolean(opts.flags.offline || env.AIRTIGHT_OFFLINE),
          timeoutMs,
        });
        advisoryCoverage = { ...coverage, lockfiles: lockfiles.length };
        for (const adv of advisories) {
          if (!isSuppressed || !isSuppressed(adv)) {
            findings.push(adv);
          }
        }
      } catch (err) {
        // The lookup itself is fail-open, but a failure must still be visible:
        // a swallowed error reads as "no advisories", which is a false all-clear.
        advisoryCoverage = {
          source: 'osv', total: new Set(allDeps.map((d) => `${d.ecosystem}:${d.name}@${d.version}`)).size,
          checked: 0, fresh: 0, stale: 0, unchecked: allDeps.length, detailsMissing: 0,
          offline: false, complete: false, oldestFetchedAt: null,
          errors: [String(err?.message || err)], lockfiles: lockfiles.length,
        };
      }
    }
  }

  if (opts.useConfig && config.severityOverrides && Object.keys(config.severityOverrides).length > 0) {
    findings = applySeverityOverrides(findings, config.severityOverrides);
  }

  if (opts.flags.correlate) {
    try {
      const targetPaths = opts.paths.length ? opts.paths : defaultPaths;
      const correlation = correlateAttackSurface(targetPaths, { root });
      if (correlation.attackPaths.length > 0) {
        for (const ap of correlation.attackPaths) {
          for (const f of findings) {
            if (f.file === ap.routeFile) {
              if (Math.abs(f.line - ap.sinkLine) <= 5 || Math.abs(f.line - ap.routeLine) <= 30) {
                f.severity = 'critical';
              }
            }
          }
        }
      }
    } catch {
      // Correlation fail-open guarantee
    }
  }

  let baselineIgnored = 0;

  if (opts.flags.baseline) {
    const baselineIds = store.loadBaseline(resolve(root, opts.flags.baseline));
    const totalBefore = findings.length;
    findings = store.filterBaseline(findings, baselineIds);
    baselineIgnored = totalBefore - findings.length;
  }

  return {
    ...scanned,
    findings,
    root,
    allRuleIds,
    rules,
    meta: {
      filesScanned: files.length - scanned.skipped.length,
      rulesApplied: rules.length,
      ...(baselineIgnored > 0 ? { baselineIgnored } : {}),
      ...(advisoryCoverage ? { advisories: advisoryCoverage } : {}),
    },
  };
}

async function cmdDetect(argv, io, env) {
  const opts = parseArgs(argv);
  const format = opts.format || (opts.json ? 'json' : opts.compact ? 'compact' : 'text');
  if (format !== 'text' && format !== 'json' && format !== 'sarif' && format !== 'compact') {
    throw new Error(`unknown output format: "${format}" (expected: text, json, sarif, compact)`);
  }
  const { findings, vault, meta, rules } = await runScan(opts, env);
  if (format === 'sarif') {
    io.out(renderSarif({ findings, vault, meta, rules, version: VERSION }));
  } else if (format === 'json') {
    io.out(renderJson({ findings, vault, meta }));
  } else if (format === 'compact') {
    io.out(renderCompact({ findings, vault, meta, fixableRules: new Set(Object.keys(FIXERS)) }));
  } else {
    io.out(renderText({ findings, vault, meta }));
  }
  // A run that could not check advisories must be able to fail a pipeline that
  // depends on the answer.
  if (opts.flags['require-advisories'] && meta.advisories && !meta.advisories.complete) return 1;
  return findings.length > 0 ? 2 : 0;
}

/**
 * airtight watch: dependency advisories for a repo (or a declared stack),
 * ranked, with action items and a delta against the previous run. Stateless
 * apart from one JSON file, so cron, CI or an agent can schedule it.
 */
async function cmdWatch(argv, io, env) {
  const opts = parseArgs(argv);
  const root = process.cwd();
  const format = opts.format || 'markdown';
  if (!['markdown', 'md', 'json', 'text'].includes(format)) {
    throw new Error(`unknown watch format: "${format}" (expected: markdown, json, text)`);
  }
  const failOn = opts.flags['fail-on'] || 'any';
  if (!FAIL_ON.includes(failOn)) throw new Error(`unknown --fail-on "${failOn}" (expected: ${FAIL_ON.join(', ')})`);
  const maxAgeHours = opts.flags['max-age'] !== undefined ? Number(opts.flags['max-age']) : null;
  if (maxAgeHours !== null && !(maxAgeHours >= 0)) throw new Error('--max-age takes hours, e.g. --max-age 6');

  const config = opts.useConfig ? loadConfig(root) : { detector: {} };
  const isSuppressed = opts.useConfig ? buildFilter(config) : null;

  const paths = opts.paths.length || opts.components?.length || opts.sboms?.length ? opts.paths : ['.'];
  const report = await runWatch({
    root,
    paths,
    components: opts.components || [],
    sboms: opts.sboms || [],
    exposure: opts.flags.exposure,
    offline: Boolean(opts.flags.offline || env.AIRTIGHT_OFFLINE),
    maxAgeMs: maxAgeHours === null ? undefined : maxAgeHours * 3600 * 1000,
    timeoutMs: Number(opts.flags['osv-timeout']) || undefined,
    enrich: !opts.flags['no-enrich'],
    inventory: !opts.flags['no-components'],
    reachability: !opts.flags['no-reachability'],
    pins: !opts.flags['no-pins'],
    statePath: opts.flags['no-state'] ? null : (opts.flags.state || DEFAULT_STATE_PATH),
    writeState: !opts.flags['dry-run'],
    isSuppressed,
    cacheDir: join(root, '.airtight', 'cache'),
  });

  const text = format === 'json' ? renderWatchJson(report)
    : format === 'text' ? renderWatchText(report)
      : renderWatchMarkdown(report);
  if (opts.flags.out) {
    const dest = resolve(root, opts.flags.out);
    mkdirSync(dirname(dest), { recursive: true });
    writeFileSync(dest, `${text}\n`, 'utf8');
    // The headline still goes to the terminal: a file nobody opened must not
    // be the only place an INCOMPLETE verdict appears.
    io.out(renderWatchText(report));
    io.out(`report written to ${opts.flags.out}`);
  } else {
    io.out(text);
  }

  const cov = report.coverage;
  if (opts.flags['require-advisories'] && !(cov.advisories.complete && cov.components.complete && cov.checkedAnything)) return 1;
  return shouldFail(report, failOn) ? 2 : 0;
}

function cmdDiff(argv, io, env) {
  const opts = parseArgs(argv);
  const format = opts.format || (opts.json ? 'json' : opts.compact ? 'compact' : 'text');
  if (format !== 'text' && format !== 'json' && format !== 'compact' && format !== 'pr-comments') {
    throw new Error(`unknown output format: "${format}" (expected: text, json, compact, pr-comments)`);
  }
  const root = process.cwd();
  let rules = loadRules(env);
  const config = opts.useConfig ? loadConfig(root) : { detector: {} };
  const isSuppressed = opts.useConfig ? buildFilter(config) : null;

  if (opts.useConfig && config.rulePaths?.length > 0) {
    try {
      rules = [...rules, ...loadCustomRules(root, config)];
    } catch {}
  }

  if (opts.tier === 'immediate') rules = immediateTier(rules);
  if (opts.packs.length) rules = rules.filter((r) => opts.packs.includes(r.pack));

  const res = scanDiff({
    root,
    staged: Boolean(opts.flags.staged),
    ref: opts.flags.ref || null,
    base: opts.flags.base || null,
    paths: opts.paths,
    rules,
    config,
    isSuppressed,
  });

  if (format === 'json') {
    const payload = res.vault.scrubDeep({
      version: 1,
      staged: res.staged,
      ref: res.ref,
      changedFiles: res.changedFiles,
      ...res.meta,
      findings: res.findings,
    });
    io.out(JSON.stringify(payload, null, 2));
  } else if (format === 'pr-comments') {
    const comments = renderPrComments({ findings: res.findings, vault: res.vault });
    io.out(JSON.stringify(comments, null, 2));
  } else if (format === 'compact') {
    io.out(renderCompact({
      findings: res.findings,
      vault: res.vault,
      meta: res.meta,
      fixableRules: new Set(Object.keys(FIXERS)),
    }));
  } else {
    io.out(renderText({ findings: res.findings, vault: res.vault, meta: res.meta }));
    const fixableCount = res.findings.filter((f) => f.fixAvailable).length;
    if (fixableCount > 0) {
      io.out(`\n[tip] ${fixableCount} finding(s) in this diff have automated surgical fixes (` + '`airtight fix --dry-run`' + ').');
    }
  }
  return res.findings.length > 0 ? 2 : 0;
}

function cmdGuide(argv, io, env) {
  const opts = parseArgs(argv);
  const root = process.cwd();
  let rules = [];
  try { rules = loadRules(env); } catch {}

  const query = opts.paths.join(' ');
  const stack = opts.flags.stack || null;
  const guide = buildSecurityGuide({ query, stack, root, rules });

  if (opts.json || opts.format === 'json') {
    io.out(JSON.stringify(guide, null, 2));
  } else if (opts.compact || opts.format === 'compact') {
    io.out(renderGuideCompact(guide));
  } else {
    io.out(renderGuideText(guide));
  }
  return 0;
}

function cmdRules(argv, io, env) {
  const opts = parseArgs(argv);
  let rules = loadRules(env);
  if (opts.packs.length) rules = rules.filter((r) => opts.packs.includes(r.pack));
  if (opts.flags['count-by-pack']) {
    const counts = {};
    for (const r of rules) counts[r.pack] = (counts[r.pack] ?? 0) + 1;
    if (opts.json) {
      io.out(JSON.stringify(counts, null, 2));
    } else {
      for (const [pack, count] of Object.entries(counts).sort()) {
        io.out(`${pack.padEnd(16)} ${count}`);
      }
      io.out(`\ntotal: ${rules.length}`);
    }
    return 0;
  }
  if (opts.json) { io.out(JSON.stringify(rules.map(stripCompiled), null, 2)); return 0; }
  const lines = rules.map((r) =>
    `${r.id.padEnd(40)} ${`${r.severity}/${r.confidence}`.padEnd(20)} ${r.tier.padEnd(9)} ${r.name}`
  );
  lines.push(`\n${rules.length} rule(s).`);
  io.out(lines.join('\n'));
  return 0;
}

const stripCompiled = ({ re, notRe, requireRe, ...rest }) => rest;

// ----------------------------------------------------------------- findings

async function cmdFindings(argv, io, env) {
  const [sub, ...rest] = argv;
  const opts = parseArgs(rest);
  const root = process.cwd();

  switch (sub) {
    case 'sync': {
      const { findings, vault } = await runScan(opts, env);
      const { records, events } = store.reconcile(store.load(root), findings);
      const written = store.save(root, records);

      // Scrub even here. Records carry titles and locations rather than
      // values, but the vault is cheap and the guarantee should not depend on
      // remembering which fields are safe.
      if (opts.json) { io.out(vault.scrub(JSON.stringify({ events, total: written }, null, 2))); }
      else {
        io.out(`airtight: ${written} finding(s) tracked in ${store.STORE_PATH}`);
        io.out(`  new ${events.added} · regressed ${events.regressed} · fixed ${events.fixed}`
          + ` · unchanged ${events.unchanged} · waivers expired ${events.waiverExpired}`);
      }
      return events.added + events.regressed > 0 ? 2 : 0;
    }

    case 'list': {
      const records = [...store.load(root).values()]
        .filter((r) => !opts.flags.status || r.status === opts.flags.status)
        .sort((a, b) => a.severity.localeCompare(b.severity) || a.id.localeCompare(b.id));
      if (opts.json) { io.out(JSON.stringify(records, null, 2)); return 0; }
      if (opts.compact) {
        for (const r of records) {
          io.out(`[${r.severity.toUpperCase()}/${r.status}] ${r.location} ${r.rule} (${r.id}) — ${r.title}`);
        }
        return 0;
      }
      for (const r of records) {
        io.out(`${r.id}  ${r.status.padEnd(9)} ${`${r.severity}/${r.confidence}`.padEnd(20)} ${r.location}`);
        io.out(`             ${r.rule} — ${r.title}`);
      }
      const s = store.summarize(store.load(root));
      io.out(`\n${s.total} tracked: ${Object.entries(s.byStatus).map(([k, v]) => `${v} ${k}`).join(', ') || 'none'}`);
      return 0;
    }

    case 'accept': {
      const [id] = opts.paths;
      if (!id) throw new Error('usage: airtight findings accept <id> --reason "..." --approver "..."');
      const config = opts.useConfig ? loadConfig(root) : {};
      const next = store.accept(store.load(root), id, {
        reason: opts.flags.reason,
        approver: opts.flags.approver,
        expires: opts.flags.expires,
        waiverPolicy: config.waiverPolicy,
      });
      store.save(root, next);
      io.out(`airtight: ${id} accepted by ${opts.flags.approver}`
        + (opts.flags.expires ? ` until ${opts.flags.expires}` : ' with no expiry'));
      if (!opts.flags.expires) {
        io.err('airtight: this acceptance has no expiry, so nothing will ever bring it back for review');
      }
      return 0;
    }

    case 'overdue': {
      const late = store.overdue(store.load(root));
      if (opts.json) { io.out(JSON.stringify(late, null, 2)); return late.length ? 2 : 0; }
      for (const r of late) io.out(`${r.id}  ${r.severity.padEnd(8)} due ${r.due.slice(0, 10)}  ${r.location}  ${r.rule}`);
      io.out(`\n${late.length} finding(s) past their remediation deadline.`);
      return late.length ? 2 : 0;
    }

    case 'export': {
      const format = opts.format || 'json';
      const status = opts.flags.status || 'active';
      const out = store.exportFindings(store.load(root), { format, status });
      io.out(out);
      return 0;
    }

    default:
      io.err('usage: airtight findings <sync|list|accept|overdue|export>');
      return 1;
  }
}

// ------------------------------------------------------------------ context

function cmdContext(argv, io, env) {
  const root = process.cwd();
  let ruleIds = new Set();
  try { ruleIds = new Set(loadRules(env).map((r) => r.id)); } catch { /* context still useful without rules */ }
  io.out(buildContext(root, { ruleIds }));
  return 0;
}

// -------------------------------------------------------------------- hooks

function cmdHooks(argv, io, env) {
  const [sub, ...rest] = argv;
  const opts = parseArgs(rest);
  const root = env.CLAUDE_PROJECT_DIR || process.cwd();

  switch (sub) {
    case 'on':
      io.out(`airtight: hook installed in ${hooks.install(root)}`);
      hooks.setEnabled(root, true);
      io.out('  PostToolUse runs the immediate tier after each edit; Stop runs every rule over the session.');
      return 0;

    case 'off':
      hooks.setEnabled(root, false);
      io.out('airtight: hook disabled in .airtight/config.json (the manifest is left in place; use `uninstall` to remove it)');
      return 0;

    case 'uninstall': {
      const path = hooks.uninstall(root);
      io.out(path ? `airtight: hook removed from ${path}` : 'airtight: no hook manifest found');
      return 0;
    }

    case 'status': {
      const s = hooks.status(root);
      if (opts.json) { io.out(JSON.stringify(s, null, 2)); return 0; }
      io.out(`installed: ${s.installed}${s.events.length ? ` (${s.events.join(', ')})` : ''}`);
      io.out(`pretool:   ${s.preToolInstalled ? 'installed' : 'not installed'}`);
      io.out(`enabled:   ${s.enabled}`);
      io.out(`limits:    ${JSON.stringify(s.limits)}`);
      io.out(`waivers:   ${s.suppressions.ignoreValues} value, ${s.suppressions.ignoreFiles.length} file, ${s.suppressions.ignoreRules.length} rule`);
      return 0;
    }

    case 'pretool': {
      const mode = rest[0] || 'status';
      if (mode === 'on') {
        io.out(`airtight: PreToolUse guard installed in ${hooks.installPreTool(root)}`);
        io.out('  Blocks destructive shell commands, credential exfiltration, VCS/SSH tampering, and metadata SSRF before execution.');
        return 0;
      }
      if (mode === 'off' || mode === 'uninstall') {
        const path = hooks.uninstallPreTool(root);
        io.out(path ? `airtight: PreToolUse guard removed from ${path}` : 'airtight: no hook manifest found');
        return 0;
      }
      const s = hooks.status(root);
      io.out(`pretool: ${s.preToolInstalled ? 'installed' : 'not installed'}`);
      return 0;
    }

    case 'ignore-value': {
      const [rule, value] = opts.paths;
      io.out(`airtight: waiver added to ${hooks.ignoreValue(root, {
        rule, value, fingerprint: opts.flags.fingerprint, files: opts.files, reason: opts.flags.reason,
      })}`);
      return 0;
    }

    case 'ignore-file':
      io.out(`airtight: ${hooks.ignoreFile(root, opts.paths[0])} updated`);
      io.err(hooks.ESCALATION_NOTICE);
      return 0;

    case 'ignore-rule':
      io.out(`airtight: ${hooks.ignoreRule(root, opts.paths[0])} updated`);
      io.err(hooks.ESCALATION_NOTICE);
      return 0;

    default:
      io.err('usage: airtight hooks <on|off|uninstall|status|pretool <on|off|status>|ignore-value|ignore-file|ignore-rule>');
      return 1;
  }
}

function cmdVet(argv, io, env) {
  const opts = parseArgs(argv);
  const root = process.cwd();
  if (opts.flags.inventory) {
    const inv = inventoryShadowAi({ root, includeHome: Boolean(opts.flags.home) });
    if (opts.json) io.out(JSON.stringify(inv, null, 2));
    else io.out(renderInventoryText(inv));
    return inv.summary.highRiskAssets > 0 ? 2 : 0;
  }
  const target = opts.paths[0] || '.';
  const rules = loadRules(env);
  const report = vetTarget(target, { root, rules });
  if (opts.json) io.out(JSON.stringify(report, null, 2));
  else if (opts.compact) io.out(renderVetCompact(report));
  else io.out(renderVetText(report));
  return report.verdict === 'PASS' ? 0 : 2;
}

// ----------------------------------------------------------------- controls

async function cmdControls(argv, io, env) {
  const [sub, ...rest] = argv;
  const opts = parseArgs(rest);
  const root = process.cwd();
  const { controls } = loadControls(root);

  if (controls.length === 0) {
    io.err(`airtight: no controls declared in ${'.airtight/controls.json'}`);
    return 1;
  }

  const { findings, allRuleIds } = await runScan(opts, env);
  const results = verifyControls(controls, findings, allRuleIds);

  if (sub === 'coverage') {
    const framework = opts.flags.framework;
    if (!framework) {
      io.out(`frameworks declared: ${frameworksIn(controls).join(', ') || 'none'}`);
      return 0;
    }
    const coverage = frameworkCoverage(controls, framework, results);
    if (opts.json) { io.out(JSON.stringify(coverage, null, 2)); }
    else {
      for (const c of coverage) {
        io.out(`${c.satisfied ? 'ok  ' : 'GAP '} ${c.reference.padEnd(12)} ${c.controls.map((x) => `${x.control} (${x.status}/${x.verdict})`).join(', ')}`);
      }
      const gaps = coverage.filter((c) => !c.satisfied).length;
      io.out(`\n${coverage.length} ${framework} reference(s), ${gaps} with a gap.`);
    }
    return coverage.some((c) => !c.satisfied) ? 2 : 0;
  }

  if (sub === 'export') {
    const format = opts.flags.format || 'json';
    const framework = opts.flags.framework || 'all';
    const rules = loadRules(env);
    const out = exportControls(root, { format, framework, findings, rules });
    io.out(out);
    return 0;
  }

  if (sub !== 'verify') { io.err('usage: airtight controls <verify|coverage|export>'); return 1; }

  if (opts.json) { io.out(JSON.stringify(results, null, 2)); }
  else {
    for (const r of results) {
      const mark = { holding: 'ok  ', failing: 'FAIL', unverifiable: '??  ', broken: 'ERR ' }[r.verdict];
      io.out(`${mark} ${r.id.padEnd(28)} ${r.reason}`);
      for (const f of r.failures) io.out(`       ${f.at}  ${f.rule} (${f.severity})`);
    }
    const failing = results.filter((r) => r.verdict === 'failing').length;
    const broken = results.filter((r) => r.verdict === 'broken').length;
    const unverifiable = results.filter((r) => r.verdict === 'unverifiable').length;
    io.out(`\n${results.length} control(s): ${results.length - failing - broken - unverifiable} holding,`
      + ` ${failing} failing, ${unverifiable} unverifiable, ${broken} broken.`);
  }
  return results.some((r) => r.verdict === 'failing' || r.verdict === 'broken') ? 2 : 0;
}

function cmdSbom(argv, io, env) {
  const opts = parseArgs(argv);
  const root = process.cwd();
  const target = opts.paths.length ? resolve(root, opts.paths[0]) : root;
  const sbom = generateCycloneDx({ root: target });
  io.out(sbom);
  return 0;
}

function cmdMap(argv, io, env) {
  const opts = parseArgs(argv);
  const root = process.cwd();
  const paths = opts.paths.length ? opts.paths : ['.'];
  if (opts.flags['with-exposure']) {
    const correlation = correlateAttackSurface(paths, { root });
    io.out(JSON.stringify(correlation, null, 2));
    return 0;
  }
  const attackMap = generateAttackSurfaceMap(paths, { root });
  io.out(JSON.stringify(attackMap, null, 2));
  return 0;
}

function cmdCorrelate(argv, io, env) {
  const opts = parseArgs(argv);
  const root = process.cwd();
  const paths = opts.paths.length ? opts.paths : ['.'];
  const correlation = correlateAttackSurface(paths, { root });

  if (opts.json) {
    io.out(JSON.stringify(correlation, null, 2));
    return correlation.attackPaths.length > 0 ? 2 : 0;
  }

  const { summary, attackPaths, ingressRules, servicePorts } = correlation;
  if (opts.compact) {
    if (attackPaths.length === 0) {
      io.out(`OK 0 exposed attack paths (${summary.totalRoutes} routes, ${summary.totalPublicIngressRules} public ingress)`);
      return 0;
    }
    io.out(`FAIL ${attackPaths.length} exposed attack path(s)`);
    for (const ap of attackPaths) {
      io.out(`[CRITICAL] ${ap.routeFile}:${ap.sinkLine} ${ap.sinkType.toUpperCase()} via ${ap.method} ${ap.path} (port ${ap.exposedPort}, ${ap.publicIngress.cidr})`);
    }
    return 2;
  }

  io.out('airtight: cross-layer exposure correlation');
  io.out(`  ingress rules: ${summary.totalPublicIngressRules} public, ${ingressRules.length - summary.totalPublicIngressRules} internal`);
  io.out(`  discovered service ports: ${servicePorts.length ? servicePorts.map((sp) => sp.port).join(', ') : 'none'}`);
  io.out(`  routes analyzed: ${summary.totalRoutes} (${summary.totalExposedRoutes} internet-facing, ${summary.totalInternalRoutes} internal/unmapped)`);
  io.out(`  correlated attack paths: ${summary.totalAttackPaths}`);

  if (attackPaths.length > 0) {
    io.out('\n[!] Discovered Attack Paths:');
    for (const ap of attackPaths) {
      io.out(`\n  [CRITICAL] ${ap.sinkType.toUpperCase()} Sink reachable from Internet`);
      io.out(`    Exposure: ${ap.publicIngress.source} (${ap.publicIngress.cidr} -> port ${ap.exposedPort})`);
      io.out(`    Route:    ${ap.method} ${ap.path} (${ap.routeFile}:${ap.routeLine})`);
      io.out(`    Sink:     ${ap.sinkSnippet || ap.sinkType} (${ap.routeFile}:${ap.sinkLine})`);
      io.out('    Attack Path Graph:');
      io.out('      Internet [0.0.0.0/0]');
      io.out(`      │ (port ${ap.exposedPort} via ${ap.publicIngress.source})`);
      io.out('      ▼');
      io.out(`      ${ap.method} ${ap.path} (${ap.framework})`);
      io.out('      │');
      io.out('      ▼');
      io.out(`      Sink: ${ap.sinkType.toUpperCase()} (${ap.routeFile}:${ap.sinkLine})`);
    }
    return 2;
  }

  io.out('\nNo exposed attack paths discovered.');
  return 0;
}

function cmdFix(argv, io, env) {
  const opts = parseArgs(argv);
  const root = (opts.paths.length === 1 && existsSync(opts.paths[0]) && statSync(opts.paths[0]).isDirectory())
    ? resolve(opts.paths[0])
    : process.cwd();
  const paths = opts.paths.length ? opts.paths : ['.'];
  const dryRun = Boolean(opts.flags['dry-run']);
  const ruleFilter = opts.flags.rule || null;
  const verifyTestsCmd = opts.flags['verify-tests'] || null;
  const rules = loadRules(env);

  const result = applyFixes(paths, { root, dryRun, ruleFilter, rules, verifyTestsCmd });

  if (opts.json) {
    io.out(JSON.stringify(result, null, 2));
    return result.rolledBack ? 1 : 0;
  }

  if (result.rolledBack) {
    io.err(`airtight fix: test verification failed (${verifyTestsCmd}); rolled back ${result.diffs.length} file(s).`);
    if (result.testVerification?.error) io.err(result.testVerification.error);
    return 1;
  }

  if (result.filesCount === 0) {
    io.out('airtight fix: no fixable mechanical findings found.');
    return 0;
  }

  io.out(`airtight fix: ${dryRun ? 'previewing' : 'applied'} fixes across ${result.filesCount} file(s) (${result.fixedCount} finding(s)):`);
  for (const diffObj of result.diffs) {
    io.out(`\n# File: ${diffObj.file} (${diffObj.rules.join(', ')})`);
    io.out(diffObj.diff);
  }

  if (dryRun) {
    io.out('\n[dry-run] No files were modified. Re-run without --dry-run to apply these fixes.');
  } else {
    const verifiedMsg = result.testVerification?.passed ? ' Tests verified.' : '';
    io.out(`\n[ok] Successfully applied fixes.${verifiedMsg}${result.storeUpdated ? ' Updated .airtight/findings.ndjson.' : ''}`);
  }
  return 0;
}

function cmdVerifyReport(argv, io) {
  const opts = parseArgs(argv);
  const root = process.cwd();
  const filePath = opts.files?.[0] || opts.paths[0] || null;
  const content = filePath ? readFileSync(resolve(root, filePath), 'utf8') : readStdin();
  const result = verifyReportCitations(content, { root });

  if (opts.json) {
    io.out(JSON.stringify(result, null, 2));
  } else if (result.invalidCount === 0) {
    io.out(`airtight verify-report: ${result.validCount}/${result.totalCitations} citation(s) verified.`);
  } else {
    io.err(`airtight verify-report: ${result.invalidCount} invalid citation(s) out of ${result.totalCitations}:`);
    for (const inv of result.invalid) {
      io.err(`  - ${inv.citation}: ${inv.reason}`);
    }
  }
  return result.invalidCount > 0 ? 2 : 0;
}

function cmdGuard(argv, io, env) {
  const [toolName, ...rest] = argv;
  const opts = parseArgs(rest);

  if (!toolName) {
    io.err('usage: airtight guard <bash|write|sql|fetch> [target/command]');
    return 1;
  }

  const tool = toolName.toLowerCase();
  const input = { tool };
  const target = opts.paths.join(' ');

  if (tool === 'bash') input.command = target;
  else if (tool === 'write') input.path = opts.paths[0] || target;
  else if (tool === 'sql') input.query = target;
  else if (tool === 'fetch') input.url = target;

  const result = evaluateGuard(input);

  if (opts.json) {
    io.out(JSON.stringify(result, null, 2));
    return result.verdict === 'block' ? 2 : 0;
  }

  if (result.verdict === 'block') {
    io.err(`[BLOCKED] ${result.rule} (${result.cwe || 'CWE'}): ${result.reason}`);
    if (result.suggestion) io.err(`Suggested:  ${result.suggestion}`);
    return 2;
  }

  if (result.verdict === 'warn') {
    io.out(`[WARNING] ${result.rule} (${result.cwe || 'CWE'}): ${result.reason}`);
    if (result.suggestion) io.out(`Suggested:  ${result.suggestion}`);
    return 0;
  }

  io.out(`[ALLOWED] ${result.reason}`);
  return 0;
}

function cmdShield(argv, io, env) {
  const opts = parseArgs(argv);
  const root = process.cwd();
  const paths = opts.paths.length ? opts.paths : ['.'];
  const sanitize = Boolean(opts.flags.sanitize || opts.flags.clean);

  const result = scanWorkspaceShield(paths, { root, sanitize });

  if (opts.json) {
    io.out(JSON.stringify(result, null, 2));
    return result.threatsCount > 0 ? 2 : 0;
  }

  if (opts.compact) {
    if (result.threatsCount === 0) {
      io.out(`OK 0 shield threats (${result.scannedFiles} files)`);
      return 0;
    }
    io.out(`FAIL ${result.threatsCount} shield threat(s) (${result.scannedFiles} files)`);
    for (const t of result.threats) {
      io.out(`[${t.severity.toUpperCase()}] ${t.file}:${t.line} ${t.rule} (${t.cwe}) — ${t.remediation}`);
    }
    return 2;
  }

  if (result.threatsCount === 0) {
    io.out(`airtight shield: clean across ${result.scannedFiles} file(s). No prompt poisoning or invisible unicode detected.`);
    return 0;
  }

  io.err(`airtight shield: detected ${result.threatsCount} threat(s) across ${result.scannedFiles} file(s):`);
  for (const t of result.threats) {
    io.err(`\n[${t.severity.toUpperCase()}] ${t.file}:${t.line} — ${t.description} [${t.cwe}]`);
    io.err(`  Snippet:     ${t.snippet}`);
    io.err(`  Remediation: ${t.remediation}`);
  }

  if (sanitize && result.sanitizedCount > 0) {
    io.out(`\n[ok] Sanitized invisible unicode characters in ${result.sanitizedCount} file(s).`);
  }

  return 2;
}

function cmdDashboard(argv, io, env) {
  const opts = parseArgs(argv);
  const root = process.cwd();
  const paths = opts.paths.length ? opts.paths : ['.'];
  const data = compileDashboardData(root, { paths });

  if (opts.json) {
    io.out(JSON.stringify(data, null, 2));
    return 0;
  }

  io.out(renderTerminalDashboard(data));
  return 0;
}

/** Async verbs reject outside run()'s try/catch; keep the same error contract. */
function guarded(promise, io) {
  return promise.catch((err) => {
    io.err(`airtight: ${err.message}`);
    return 1;
  });
}

export function run(argv, io = defaultIo(), env = process.env) {
  const [verb, ...rest] = argv;
  try {
    switch (verb) {
      case undefined:
      case '--help':
      case '-h':
      case 'help': io.out(USAGE); return 0;
      case '--version':
      case '-v': io.out(VERSION); return 0;
      case 'engine-probe': io.out(`airtight-engine ${VERSION}`); return 0;
      case 'detect': return guarded(cmdDetect(rest, io, env), io);
      case 'watch': return guarded(cmdWatch(rest, io, env), io);
      case 'diff': return cmdDiff(rest, io, env);
      case 'guide': return cmdGuide(rest, io, env);
      case 'rules': return cmdRules(rest, io, env);
      case 'fix': return cmdFix(rest, io, env);
      case 'map': return cmdMap(rest, io, env);
      case 'correlate': return cmdCorrelate(rest, io, env);
      case 'mcp': return runMcpServer(io, env);
      case 'lsp': return runLspServer(io, env);
      case 'guard': return cmdGuard(rest, io, env);
      case 'shield': return cmdShield(rest, io, env);
      case 'vet': return cmdVet(rest, io, env);
      case 'dashboard':
      case 'ui': return cmdDashboard(rest, io, env);
      case 'findings': return guarded(cmdFindings(rest, io, env), io);
      case 'verify-report': return cmdVerifyReport(rest, io);
      case 'context': return cmdContext(rest, io, env);
      case 'sbom': return cmdSbom(rest, io, env);
      case 'hook': return runHook(io, env, readStdin());
      case 'hooks': return cmdHooks(rest, io, env);
      case 'controls': return guarded(cmdControls(rest, io, env), io);
      default:
        io.err(`airtight: unknown command "${verb}"\n\n${USAGE}`);
        return 1;
    }
  } catch (err) {
    io.err(`airtight: ${err.message}`);
    return 1;
  }
}

function defaultIo() {
  return {
    out: (s) => process.stdout.write(`${s}\n`),
    err: (s) => process.stderr.write(`${s}\n`),
  };
}

/**
 * Entry-point detection, via realpath.
 *
 * The idiomatic `import.meta.url === \`file://${process.argv[1]}\`` is wrong
 * the moment the invocation path crosses a symlink: argv[1] keeps the path as
 * typed while import.meta.url is resolved. /tmp on macOS is a symlink to
 * /private/tmp, /home is often a symlink to /Users, and plenty of people keep
 * their projects behind one.
 *
 * The failure mode is the worst available: the module loads, nothing runs, and
 * the process exits 0. The launcher succeeds, the hook reports no findings,
 * and the user concludes the code is clean. Compare resolved paths.
 */
function isEntryPoint() {
  if (!process.argv[1]) return false;
  try {
    return import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href;
  } catch {
    return false;
  }
}

function safeExit(code = 0) {
  process.exitCode = code;
  try { process.stdout._handle?.setBlocking?.(true); } catch {}
  try { process.stderr._handle?.setBlocking?.(true); } catch {}
  if (process.stdout.writableLength > 0 || process.stderr.writableLength > 0) {
    let pending = 2;
    const done = () => {
      if (--pending <= 0) process.exit(code);
    };
    process.stdout.write('', done);
    process.stderr.write('', done);
  } else {
    process.exit(code);
  }
}

if (isEntryPoint()) {
  const result = run(process.argv.slice(2));
  if (result && typeof result.then === 'function') {
    result.then((code) => safeExit(code ?? 0)).catch((err) => {
      process.stderr.write(`airtight: ${err.message}\n`);
      safeExit(1);
    });
  } else {
    safeExit(result);
  }
}
