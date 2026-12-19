// Model Context Protocol (MCP) Native Server for Airtight.
//
// Exposes Airtight security tools directly to AI coding environments
// (Claude Desktop, Cursor, Windsurf, Cline, Zed) over standard JSON-RPC 2.0 stdio.
//
// Zero external dependencies: pure Node.js ESM using readline and JSON-RPC 2.0.

import { createInterface } from 'node:readline';
import { readFileSync, existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { compileAll, immediateTier } from './rules.mjs';
import { collectTargets, scanFiles } from './scan.mjs';
import { loadConfig, buildFilter, loadCustomRules, applySeverityOverrides } from './config.mjs';
import { renderText, renderJson, renderCompact } from './render.mjs';
import { generateAttackSurfaceMap } from './map.mjs';
import { correlateAttackSurface } from './correlate.mjs';
import { generateCycloneDx } from './sbom.mjs';
import { detectLockfilesIn, parseLockfile } from './lockfile.mjs';
import { lookupAdvisories } from './osv.mjs';
import * as store from './store.mjs';
import { loadControls, verifyControls, frameworkCoverage, frameworksIn } from './controls.mjs';
import { calculateCvss31, parseCvssVector } from './cvss.mjs';
import { applyFixes, FIXERS } from './fix.mjs';
import { evaluateGuard } from './guard.mjs';
import { scanWorkspaceShield, inspectContentForShield, sanitizeContent } from './shield.mjs';
import { compileDashboardData } from './dashboard.mjs';
import { scanDiff } from './diff.mjs';
import { buildSecurityGuide, renderGuideText, renderGuideCompact } from './guide.mjs';
import { runWatch, DEFAULT_STATE_PATH } from './watch.mjs';
import { renderWatchMarkdown, renderWatchJson, renderWatchText } from './watch-render.mjs';
import { vetTarget, inventoryShadowAi, renderVetText, renderVetCompact, renderInventoryText } from './vet.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
export const SERVER_NAME = 'airtight';
export const SERVER_VERSION = '0.16.3';
export const PROTOCOL_VERSION = '2024-11-05';

function loadRulesBundle(env = process.env) {
  if (env.AIRTIGHT_RULES && existsSync(env.AIRTIGHT_RULES)) {
    return compileAll(JSON.parse(readFileSync(env.AIRTIGHT_RULES, 'utf8')));
  }
  const candidates = [
    join(HERE, '..', 'build', 'rules.json'),
    join(HERE, '..', '..', 'skill', 'scripts', 'rules.json'),
    join(HERE, '..', '..', 'rules.json'),
  ];
  for (const p of candidates) {
    if (existsSync(p)) {
      return compileAll(JSON.parse(readFileSync(p, 'utf8')));
    }
  }
  return [];
}

export const TOOLS = [
  {
    name: 'airtight_detect',
    description: 'Scan codebase for deterministic security findings (injection sinks, secrets, misconfigurations, container/IaC flaws).',
    inputSchema: {
      type: 'object',
      properties: {
        paths: {
          type: 'array',
          items: { type: 'string' },
          description: 'Directories or files to scan (default: ["."])',
        },
        tier: {
          type: 'string',
          enum: ['all', 'immediate'],
          description: 'Rule tier: "all" for deep sweep, "immediate" for hook-level high-confidence rules',
        },
        packs: {
          type: 'array',
          items: { type: 'string' },
          description: 'Restrict to specific rule packs (e.g. ["secret", "terraform", "js", "compose"])',
        },
        format: {
          type: 'string',
          enum: ['text', 'json', 'compact'],
          description: 'Output format: "text", "json", or "compact" for token-optimized 1-line output (default: "text")',
        },
        offline: {
          type: 'boolean',
          description: 'If true, skip network advisory lookups and read only from cache',
        },
      },
    },
  },
  {
    name: 'airtight_check_diff',
    description: 'Incremental hunk-level git diff security scanner: evaluate ONLY uncommitted or staged git diff hunks (plus untracked files) to verify agent edits without legacy noise, attaching suggestedFixDiff when a mechanical fix exists.',
    inputSchema: {
      type: 'object',
      properties: {
        staged: {
          type: 'boolean',
          description: 'If true, scan only staged git index changes (--staged)',
        },
        ref: {
          type: 'string',
          description: 'Optional git ref to diff against (default: HEAD)',
        },
        paths: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional path filter for modified files',
        },
        tier: {
          type: 'string',
          enum: ['all', 'immediate'],
          description: 'Rule tier filter',
        },
        packs: {
          type: 'array',
          items: { type: 'string' },
          description: 'Restrict to specific rule packs',
        },
        format: {
          type: 'string',
          enum: ['text', 'json', 'compact'],
          description: 'Output format (default: "json")',
        },
      },
    },
  },
  {
    name: 'airtight_guide',
    description: 'Pre-edit security context and invariant generator: query must-hold security invariants, forbidden sinks, and secure framework idioms BEFORE writing code for a task (e.g. "jwt auth", "sql", "file upload", "ssrf", "oauth", "tenancy", "llm", "payment", "docker").',
    inputSchema: {
      type: 'object',
      properties: {
        query: {
          type: 'string',
          description: 'Task or security topic (e.g. "jwt auth", "sql pagination", "file upload", "ssrf", "stripe webhook")',
        },
        stack: {
          type: 'string',
          description: 'Optional framework override (e.g. "express", "nextjs", "fastapi", "django", "flask", "gin", "spring")',
        },
        format: {
          type: 'string',
          enum: ['text', 'json', 'compact'],
          description: 'Output format (default: "text")',
        },
      },
    },
  },
  {
    name: 'airtight_map',
    description: 'Map application HTTP routes, controller entry points, and dangerous sinks across web frameworks.',
    inputSchema: {
      type: 'object',
      properties: {
        paths: {
          type: 'array',
          items: { type: 'string' },
          description: 'Directories to map (default: ["."])',
        },
      },
    },
  },
  {
    name: 'airtight_correlate',
    description: 'Correlate infrastructure ingress rules with application routes and sinks, discovering internet-facing attack paths.',
    inputSchema: {
      type: 'object',
      properties: {
        paths: {
          type: 'array',
          items: { type: 'string' },
          description: 'Directories to correlate (default: ["."])',
        },
        format: {
          type: 'string',
          enum: ['text', 'json'],
          description: 'Output format (default: "text")',
        },
      },
    },
  },
  {
    name: 'airtight_rules',
    description: 'List available security rules, severity, confidence levels, and CWE mappings.',
    inputSchema: {
      type: 'object',
      properties: {
        packs: {
          type: 'array',
          items: { type: 'string' },
          description: 'Filter rules by pack',
        },
        tier: {
          type: 'string',
          enum: ['all', 'immediate'],
          description: 'Filter rules by tier',
        },
      },
    },
  },
  {
    name: 'airtight_findings',
    description: 'Inspect and manage tracked security findings in .airtight/findings.ndjson.',
    inputSchema: {
      type: 'object',
      properties: {
        action: {
          type: 'string',
          enum: ['list', 'sync', 'overdue'],
          description: 'Action to perform: list findings, sync from scan, or show overdue remediations',
        },
        status: {
          type: 'string',
          enum: ['open', 'accepted', 'fixed'],
          description: 'Filter findings by status (for "list" action)',
        },
      },
      required: ['action'],
    },
  },
  {
    name: 'airtight_controls',
    description: 'Verify declared compliance controls (SOC 2, ISO 27001) against codebase findings.',
    inputSchema: {
      type: 'object',
      properties: {
        sub: {
          type: 'string',
          enum: ['verify', 'coverage'],
          description: 'Subcommand: "verify" controls or evaluate "coverage"',
        },
        framework: {
          type: 'string',
          description: 'Compliance framework name (e.g. "SOC2", "ISO27001")',
        },
      },
    },
  },
  {
    name: 'airtight_sbom',
    description: 'Generate CycloneDX 1.5 Software Bill of Materials (SBOM) in JSON from repository lockfiles.',
    inputSchema: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          description: 'Target repository root (default: current directory)',
        },
      },
    },
  },
  {
    name: 'airtight_cvss',
    description: 'Calculate CVSS 3.1 base score, severity rating, and vector from metrics or parse an existing CVSS 3.1 vector string.',
    inputSchema: {
      type: 'object',
      properties: {
        vector: {
          type: 'string',
          description: 'CVSS 3.1 vector string to parse and score (e.g. "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")',
        },
        metrics: {
          type: 'object',
          description: 'CVSS 3.1 base metrics: av (N/A/L/P), ac (L/H), pr (N/L/H), ui (N/R), s (U/C), c (N/L/H), i (N/L/H), a (N/L/H)',
          properties: {
            av: { type: 'string', enum: ['N', 'A', 'L', 'P'] },
            ac: { type: 'string', enum: ['L', 'H'] },
            pr: { type: 'string', enum: ['N', 'L', 'H'] },
            ui: { type: 'string', enum: ['N', 'R'] },
            s: { type: 'string', enum: ['U', 'C'] },
            c: { type: 'string', enum: ['N', 'L', 'H'] },
            i: { type: 'string', enum: ['N', 'L', 'H'] },
            a: { type: 'string', enum: ['N', 'L', 'H'] },
          },
        },
      },
    },
  },
  {
    name: 'airtight_fix',
    description: 'Preview or apply automated surgical fixes for unambiguous mechanical security findings (Docker Compose privileged/host mode, unpinned CI actions, gitignore secrets, TLS verify flags, EBS/SQS encryption).',
    inputSchema: {
      type: 'object',
      properties: {
        paths: {
          type: 'array',
          items: { type: 'string' },
          description: 'Paths to inspect and fix (default: ["."])',
        },
        dryRun: {
          type: 'boolean',
          description: 'If true, returns unified diffs without modifying files on disk (default: true for MCP safety)',
        },
        rule: {
          type: 'string',
          description: 'Restrict fix to a specific rule ID',
        },
      },
    },
  },
  {
    name: 'airtight_guard_tool',
    description: 'Active agent execution guardrail: evaluate bash commands, file writes, SQL queries, or network fetch calls before execution to prevent destructive actions and workspace breakouts.',
    inputSchema: {
      type: 'object',
      properties: {
        tool: {
          type: 'string',
          enum: ['bash', 'write', 'sql', 'fetch'],
          description: 'The type of tool call being evaluated',
        },
        command: {
          type: 'string',
          description: 'The bash or shell command string (for tool="bash")',
        },
        path: {
          type: 'string',
          description: 'The file path being modified or created (for tool="write")',
        },
        content: {
          type: 'string',
          description: 'The content being written to file (for tool="write")',
        },
        query: {
          type: 'string',
          description: 'The SQL query string (for tool="sql")',
        },
        url: {
          type: 'string',
          description: 'The HTTP URL being fetched (for tool="fetch")',
        },
      },
      required: ['tool'],
    },
  },
  {
    name: 'airtight_shield',
    description: 'Agent memory and context poisoning shield: detect indirect prompt injection, hidden zero-width unicode smuggling, and instruction override attempts in documentation, web fetches, and memory contexts.',
    inputSchema: {
      type: 'object',
      properties: {
        paths: {
          type: 'array',
          items: { type: 'string' },
          description: 'Paths or directories to scan (default: ["."])',
        },
        content: {
          type: 'string',
          description: 'Direct in-memory text/context to inspect for prompt poisoning',
        },
        sanitize: {
          type: 'boolean',
          description: 'If true and content is provided, returns sanitized text with hidden unicode stripped',
        },
      },
    },
  },
  {
    name: 'airtight_dashboard',
    description: 'Compile interactive posture telemetry, attack surface graph metrics, guardrail status, and compliance readiness.',
    inputSchema: {
      type: 'object',
      properties: {
        paths: {
          type: 'array',
          items: { type: 'string' },
          description: 'Paths or directories to analyze (default: ["."])',
        },
      },
    },
  },
  {
    name: 'airtight_watch',
    description: 'Run dependency CVE and runtime/infrastructure end-of-life monitoring across lockfiles, SBOMs, or declared components with EPSS/KEV ranking, import-level reachability, delta tracking, and explicit coverage.',
    inputSchema: {
      type: 'object',
      properties: {
        paths: {
          type: 'array',
          items: { type: 'string' },
          description: 'Repository or directory paths to scan (default: ["."])',
        },
        components: {
          type: 'array',
          items: { type: 'string' },
          description: 'Explicit components to check, e.g. ["npm:lodash@4.17.15"]',
        },
        sboms: {
          type: 'array',
          items: { type: 'string' },
          description: 'CycloneDX SBOM file paths to check',
        },
        exposure: {
          type: 'string',
          enum: ['internet-facing', 'internal', 'unknown'],
          description: 'Override per-repo exposure derived from infrastructure files',
        },
        offline: {
          type: 'boolean',
          description: 'Use cached advisory/lifecycle data only (no network)',
        },
        noComponents: {
          type: 'boolean',
          description: 'Skip runtime, container image, and Terraform end-of-life checks',
        },
        noReachability: {
          type: 'boolean',
          description: 'Skip static import-level reachability tagging',
        },
        noPins: {
          type: 'boolean',
          description: 'Skip Terraform provider/module and GitHub Actions pin checks',
        },
        noState: {
          type: 'boolean',
          description: 'Do not read or write the watch delta state file',
        },
        format: {
          type: 'string',
          enum: ['json', 'markdown', 'text'],
          description: 'Output format (default: "json")',
        },
      },
    },
  },
  {
    name: 'airtight_vet',
    description: 'Pre-install security vetting for MCP servers, agent skills, plugins, and shadow-AI configuration inventory. Strictly static and read-only.',
    inputSchema: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          description: 'Directory or config file to vet (default: ".")',
        },
        inventory: {
          type: 'boolean',
          description: 'If true, inventory shadow-AI, MCP, and agent configs across the workspace',
        },
        includeHome: {
          type: 'boolean',
          description: 'With inventory: also inspect standard user-level agent config paths',
        },
        format: {
          type: 'string',
          enum: ['json', 'text', 'compact'],
          description: 'Output format (default: "json")',
        },
      },
    },
  },
];

export async function handleToolCall(name, args = {}, { root = process.cwd(), env = process.env } = {}) {
  switch (name) {
    case 'airtight_detect': {
      const paths = args.paths?.length ? args.paths : ['.'];
      let rules = loadRulesBundle(env);
      const config = loadConfig(root);
      const isSuppressed = buildFilter(config);

      if (config.rulePaths?.length > 0) {
        try {
          rules = [...rules, ...loadCustomRules(root, config)];
        } catch {}
      }

      if (args.tier === 'immediate') rules = immediateTier(rules);
      if (args.packs?.length) rules = rules.filter((r) => args.packs.includes(r.pack));

      const files = collectTargets(root, paths.map((p) => resolve(root, p)));
      const scanned = scanFiles({ root, files, rules, config, isSuppressed });
      let findings = scanned.findings;

      if (args.tier !== 'immediate' && (!args.packs?.length || args.packs.includes('dep'))) {
        try {
          const lockfiles = detectLockfilesIn(paths, root);
          const allDeps = [];
          for (const lf of lockfiles) {
            try {
              const content = readFileSync(lf, 'utf8');
              const parsed = parseLockfile(lf, content);
              if (parsed?.dependencies?.length) allDeps.push(...parsed.dependencies);
            } catch {}
          }
          if (allDeps.length > 0) {
            const { advisories, coverage } = await lookupAdvisories(allDeps, {
              cacheDir: join(root, '.airtight', 'cache', 'osv.json'),
              offline: Boolean(args.offline || env.AIRTIGHT_OFFLINE),
            });
            scanned.meta = { ...scanned.meta, advisories: coverage };
            for (const adv of advisories) {
              if (!isSuppressed || !isSuppressed(adv)) findings.push(adv);
            }
          }
        } catch {}
      }

      if (config.severityOverrides && Object.keys(config.severityOverrides).length > 0) {
        findings = applySeverityOverrides(findings, config.severityOverrides);
      }

      const format = args.format || 'text';
      if (format === 'json') {
        return {
          content: [{ type: 'text', text: renderJson({ findings, vault: scanned.vault, meta: scanned.meta }) }],
        };
      }
      if (format === 'compact') {
        return {
          content: [{ type: 'text', text: renderCompact({ findings, vault: scanned.vault, meta: scanned.meta, fixableRules: new Set(Object.keys(FIXERS)) }) }],
        };
      }
      return {
        content: [{ type: 'text', text: renderText({ findings, vault: scanned.vault, meta: scanned.meta }) }],
      };
    }

    case 'airtight_check_diff': {
      let rules = loadRulesBundle(env);
      const config = loadConfig(root);
      const isSuppressed = buildFilter(config);

      if (config.rulePaths?.length > 0) {
        try {
          rules = [...rules, ...loadCustomRules(root, config)];
        } catch {}
      }

      if (args.tier === 'immediate') rules = immediateTier(rules);
      if (args.packs?.length) rules = rules.filter((r) => args.packs.includes(r.pack));

      const res = scanDiff({
        root,
        staged: Boolean(args.staged),
        ref: args.ref || null,
        paths: args.paths || [],
        rules,
        config,
        isSuppressed,
      });

      const format = args.format || 'json';
      if (format === 'compact') {
        return {
          content: [{
            type: 'text',
            text: renderCompact({
              findings: res.findings,
              vault: res.vault,
              meta: res.meta,
              fixableRules: new Set(Object.keys(FIXERS)),
            }),
          }],
        };
      }
      if (format === 'text') {
        return {
          content: [{ type: 'text', text: renderText({ findings: res.findings, vault: res.vault, meta: res.meta }) }],
        };
      }
      const payload = res.vault.scrubDeep({
        version: 1,
        staged: res.staged,
        ref: res.ref,
        changedFiles: res.changedFiles,
        ...res.meta,
        findings: res.findings,
      });
      return {
        content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
      };
    }

    case 'airtight_guide': {
      const rules = loadRulesBundle(env);
      const guide = buildSecurityGuide({
        query: args.query || args.topic || '',
        stack: args.stack || null,
        root,
        rules,
      });
      const format = args.format || 'text';
      if (format === 'json') {
        return {
          content: [{ type: 'text', text: JSON.stringify(guide, null, 2) }],
        };
      }
      if (format === 'compact') {
        return {
          content: [{ type: 'text', text: renderGuideCompact(guide) }],
        };
      }
      return {
        content: [{ type: 'text', text: renderGuideText(guide) }],
      };
    }

    case 'airtight_map': {
      const paths = args.paths?.length ? args.paths : ['.'];
      const attackMap = generateAttackSurfaceMap(paths, { root });
      return {
        content: [{ type: 'text', text: JSON.stringify(attackMap, null, 2) }],
      };
    }

    case 'airtight_correlate': {
      const paths = args.paths?.length ? args.paths : ['.'];
      const correlation = correlateAttackSurface(paths, { root });
      if (args.format === 'json') {
        return {
          content: [{ type: 'text', text: JSON.stringify(correlation, null, 2) }],
        };
      }
      const lines = [
        'airtight: cross-layer exposure correlation',
        `  ingress rules: ${correlation.summary.totalPublicIngressRules} public, ${correlation.ingressRules.length - correlation.summary.totalPublicIngressRules} internal`,
        `  discovered service ports: ${correlation.servicePorts.length ? correlation.servicePorts.map((sp) => sp.port).join(', ') : 'none'}`,
        `  routes analyzed: ${correlation.summary.totalRoutes} (${correlation.summary.totalExposedRoutes} internet-facing, ${correlation.summary.totalInternalRoutes} internal/unmapped)`,
        `  correlated attack paths: ${correlation.summary.totalAttackPaths}`,
      ];
      if (correlation.attackPaths.length > 0) {
        lines.push('\n[!] Discovered Attack Paths:');
        for (const ap of correlation.attackPaths) {
          lines.push(`\n  [CRITICAL] ${ap.sinkType.toUpperCase()} Sink reachable from Internet`);
          lines.push(`    Exposure: ${ap.publicIngress.source} (${ap.publicIngress.cidr} -> port ${ap.exposedPort})`);
          lines.push(`    Route:    ${ap.method} ${ap.path} (${ap.routeFile}:${ap.routeLine})`);
          lines.push(`    Sink:     ${ap.sinkSnippet || ap.sinkType} (${ap.routeFile}:${ap.sinkLine})`);
        }
      } else {
        lines.push('\nNo exposed attack paths discovered.');
      }
      return {
        content: [{ type: 'text', text: lines.join('\n') }],
      };
    }

    case 'airtight_rules': {
      let rules = loadRulesBundle(env);
      if (args.tier === 'immediate') rules = immediateTier(rules);
      if (args.packs?.length) rules = rules.filter((r) => args.packs.includes(r.pack));
      const summary = rules.map((r) => ({
        id: r.id,
        name: r.name,
        pack: r.pack,
        severity: r.severity,
        confidence: r.confidence,
        tier: r.tier,
        cwe: r.cwe,
      }));
      return {
        content: [{ type: 'text', text: JSON.stringify(summary, null, 2) }],
      };
    }

    case 'airtight_findings': {
      const action = args.action || 'list';
      if (action === 'list') {
        const records = [...store.load(root).values()]
          .filter((r) => !args.status || r.status === args.status)
          .sort((a, b) => a.severity.localeCompare(b.severity) || a.id.localeCompare(b.id));
        return {
          content: [{ type: 'text', text: JSON.stringify(records, null, 2) }],
        };
      }
      if (action === 'overdue') {
        const late = store.overdue(store.load(root));
        return {
          content: [{ type: 'text', text: JSON.stringify(late, null, 2) }],
        };
      }
      if (action === 'sync') {
        let rules = loadRulesBundle(env);
        const config = loadConfig(root);
        const isSuppressed = buildFilter(config);
        const files = collectTargets(root, [root]);
        const scanned = scanFiles({ root, files, rules, config, isSuppressed });
        const { records, events } = store.reconcile(store.load(root), scanned.findings);
        const written = store.save(root, records);
        return {
          content: [{ type: 'text', text: JSON.stringify({ events, total: written }, null, 2) }],
        };
      }
      throw new Error(`unknown findings action: ${action}`);
    }

    case 'airtight_controls': {
      const sub = args.sub || 'verify';
      const { controls } = loadControls(root);
      if (controls.length === 0) {
        return {
          content: [{ type: 'text', text: 'No controls declared in .airtight/controls.json' }],
        };
      }
      const rules = loadRulesBundle(env);
      const allRuleIds = new Set(rules.map((r) => r.id));
      const config = loadConfig(root);
      const isSuppressed = buildFilter(config);
      const files = collectTargets(root, [root]);
      const scanned = scanFiles({ root, files, rules, config, isSuppressed });
      const results = verifyControls(controls, scanned.findings, allRuleIds);

      if (sub === 'coverage') {
        const framework = args.framework;
        if (!framework) {
          return {
            content: [{ type: 'text', text: `Frameworks declared: ${frameworksIn(controls).join(', ') || 'none'}` }],
          };
        }
        const coverage = frameworkCoverage(controls, framework, results);
        return {
          content: [{ type: 'text', text: JSON.stringify(coverage, null, 2) }],
        };
      }
      return {
        content: [{ type: 'text', text: JSON.stringify(results, null, 2) }],
      };
    }

    case 'airtight_sbom': {
      const target = args.path ? resolve(root, args.path) : root;
      const sbom = generateCycloneDx({ root: target });
      return {
        content: [{ type: 'text', text: sbom }],
      };
    }

    case 'airtight_cvss': {
      let result;
      if (args.vector) {
        result = parseCvssVector(args.vector);
      } else {
        result = calculateCvss31(args.metrics || {});
      }
      return {
        content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
      };
    }

    case 'airtight_fix': {
      const paths = args.paths?.length ? args.paths : ['.'];
      const dryRun = args.dryRun !== false; // Default true for safety
      const ruleFilter = args.rule || null;
      const rules = loadRulesBundle(env);
      const result = applyFixes(paths, { root, dryRun, ruleFilter, rules });
      return {
        content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
      };
    }

    case 'airtight_guard_tool': {
      const evaluation = evaluateGuard(args);
      return {
        content: [{ type: 'text', text: JSON.stringify(evaluation, null, 2) }],
      };
    }

    case 'airtight_shield': {
      if (args.content !== undefined) {
        const findings = inspectContentForShield(args.content, 'context');
        const result = { findings };
        if (args.sanitize) {
          result.sanitized = sanitizeContent(args.content);
        }
        return {
          content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
        };
      }
      const paths = args.paths?.length ? args.paths : ['.'];
      const result = scanWorkspaceShield(paths, { root });
      return {
        content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
      };
    }

    case 'airtight_dashboard': {
      const paths = args.paths?.length ? args.paths : ['.'];
      const data = compileDashboardData(root, { paths });
      return {
        content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
      };
    }

    case 'airtight_watch': {
      const config = loadConfig(root);
      const isSuppressed = buildFilter(config);
      const paths = args.paths?.length || args.components?.length || args.sboms?.length ? (args.paths || []) : ['.'];
      const report = await runWatch({
        root,
        paths,
        components: args.components || [],
        sboms: args.sboms || [],
        exposure: args.exposure,
        offline: Boolean(args.offline || env.AIRTIGHT_OFFLINE),
        inventory: !args.noComponents,
        reachability: !args.noReachability,
        pins: !args.noPins,
        statePath: args.noState ? null : DEFAULT_STATE_PATH,
        isSuppressed,
        cacheDir: join(root, '.airtight', 'cache'),
      });
      const format = args.format || 'json';
      const text = format === 'markdown' ? renderWatchMarkdown(report)
        : format === 'text' ? renderWatchText(report)
          : renderWatchJson(report);
      return {
        content: [{ type: 'text', text }],
      };
    }

    case 'airtight_vet': {
      const format = args.format || 'json';
      if (args.inventory) {
        const inv = inventoryShadowAi({ root, includeHome: Boolean(args.includeHome) });
        const text = format === 'text' ? renderInventoryText(inv) : JSON.stringify(inv, null, 2);
        return { content: [{ type: 'text', text }] };
      }
      const rules = loadRulesBundle(env);
      const report = vetTarget(args.path || '.', { root, rules });
      const text = format === 'compact' ? renderVetCompact(report)
        : format === 'text' ? renderVetText(report)
          : JSON.stringify(report, null, 2);
      return { content: [{ type: 'text', text }] };
    }

    default:
      throw new Error(`unknown tool: ${name}`);
  }
}

export function createMcpServer({ root = process.cwd(), env = process.env, input = process.stdin, output = process.stdout } = {}) {
  const rl = createInterface({
    input,
    crlfDelay: Infinity,
    terminal: false,
  });

  function send(msg) {
    output.write(JSON.stringify(msg) + '\n');
  }

  function sendError(id, code, message, data = null) {
    send({
      jsonrpc: '2.0',
      id: id ?? null,
      error: { code, message, ...(data ? { data } : {}) },
    });
  }

  function sendResult(id, result) {
    send({
      jsonrpc: '2.0',
      id,
      result,
    });
  }

  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;

    let req;
    try {
      req = JSON.parse(trimmed);
    } catch {
      sendError(null, -32700, 'Parse error: invalid JSON');
      return;
    }

    if (!req || typeof req !== 'object' || req.jsonrpc !== '2.0') {
      sendError(req?.id ?? null, -32600, 'Invalid Request: expected jsonrpc: "2.0"');
      return;
    }

    const { id, method, params } = req;

    // Notifications (no id)
    if (id === undefined || id === null) {
      if (method === 'notifications/initialized') {
        // Handshake confirmed
        return;
      }
      return;
    }

    try {
      switch (method) {
        case 'initialize': {
          sendResult(id, {
            protocolVersion: PROTOCOL_VERSION,
            capabilities: {
              tools: {},
            },
            serverInfo: {
              name: SERVER_NAME,
              version: SERVER_VERSION,
            },
          });
          break;
        }

        case 'ping': {
          sendResult(id, {});
          break;
        }

        case 'tools/list': {
          sendResult(id, {
            tools: TOOLS,
          });
          break;
        }

        case 'tools/call': {
          if (!params?.name) {
            sendError(id, -32602, 'Invalid params: tool name is required');
            return;
          }
          const result = await handleToolCall(params.name, params.arguments || {}, { root, env });
          sendResult(id, result);
          break;
        }

        default: {
          sendError(id, -32601, `Method not found: ${method}`);
          break;
        }
      }
    } catch (err) {
      sendError(id, -32603, `Internal error: ${err.message}`);
    }
  });

  return {
    close: () => rl.close(),
  };
}

export function runMcpServer(io = { out: (s) => process.stdout.write(s) }, env = process.env) {
  return new Promise((resolve) => {
    const server = createMcpServer({
      root: process.cwd(),
      env,
      input: process.stdin,
      output: process.stdout,
    });
    let finished = false;
    const finish = () => {
      if (finished) return;
      finished = true;
      server.close();
      resolve(0);
    };
    process.stdin.on('close', finish);
    process.stdin.on('end', finish);
  });
}
