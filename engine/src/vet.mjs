// Pre-install vetting & shadow-AI inventory for MCP servers, skills, plugins,
// and IDE/agent configurations (`airtight vet`).
//
// Strictly static and read-only: NEVER executes scanned packages, install
// scripts, or MCP servers, and treats every byte read as hostile data.
// Secret values in MCP env blocks are NEVER printed verbatim.

import { readdirSync, readFileSync, statSync, existsSync } from 'node:fs';
import { basename, join, relative, resolve, extname } from 'node:path';
import { homedir } from 'node:os';
import { SKIP_DIRS } from './lockfile.mjs';
import { inspectContentForShield } from './shield.mjs';
import { scanFiles } from './scan.mjs';
import { loadConfig, buildFilter } from './config.mjs';

const MAX_BYTES = 512 * 1024;
const MAX_FILES = 1000;

const SHELL_BINS = /(?:^|[/\\])(?:bash|sh|zsh|fish|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?)$/i;
const ROOT_ARGS = new Set(['/', 'C:\\', 'C:/', '~', '$HOME']);
const SECRET_KEY_NAME = /(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY|CREDENTIAL)/i;
const ENV_REF = /^\$(?:\{[^}]+\}|[A-Za-z_][A-Za-z0-9_]*)$/;
const RISKY_TOOL_NAME = /(?:^|[_-])(?:exec|shell|bash|run_command|eval|sql|query|delete_file|write_file|rm)(?:$|[_-])/i;

const SEV_WEIGHT = { critical: 35, high: 20, medium: 10, low: 4 };
const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };

const AGENT_CONFIG_NAMES = new Set([
  '.mcp.json',
  'mcp.json',
  'claude_desktop_config.json',
  'mcp_config.json',
  'settings.json',
  'settings.local.json',
  'extensions.json',
  '.cursorrules',
  'SKILL.md',
  'AGENTS.md',
  'CLAUDE.md',
]);

const AGENT_DIR_RE = /(?:^|\/)\.(?:claude|cursor|codex|gemini|windsurf|vscode|github|opencode|agent|agents|kiro|grok|hermes)(?:\/|$)/i;

function readSafe(file) {
  try {
    if (statSync(file).size > MAX_BYTES) return null;
    return readFileSync(file, 'utf8');
  } catch {
    return null;
  }
}

function tryJson(text) {
  try { return JSON.parse(text); } catch { return null; }
}

function gradeOf(score) {
  if (score >= 50) return 'critical';
  if (score >= 25) return 'high';
  if (score >= 10) return 'medium';
  return 'low';
}

function verdictOf(findings) {
  if (findings.some((f) => f.severity === 'critical')) return 'BLOCK';
  if (findings.some((f) => f.severity === 'high' || f.severity === 'medium')) return 'REVIEW';
  return 'PASS';
}

function inspectMcpObject(obj, relFile, findings, servers) {
  const map = obj?.mcpServers && typeof obj.mcpServers === 'object' ? obj.mcpServers
    : obj?.servers && typeof obj.servers === 'object' ? obj.servers
      : obj?.context_servers && typeof obj.context_servers === 'object' ? obj.context_servers
        : null;
  if (!map) return;

  for (const [name, cfg] of Object.entries(map)) {
    if (!cfg || typeof cfg !== 'object') continue;
    const cmd = typeof cfg.command === 'string' ? cfg.command : '';
    const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
    const url = typeof cfg.url === 'string' ? cfg.url : '';
    const env = cfg.env && typeof cfg.env === 'object' ? cfg.env : {};
    const serverIssues = [];

    const add = (check, severity, cwe, message, fix) => {
      serverIssues.push(check);
      findings.push({
        source: 'vet',
        check,
        severity,
        cwe,
        file: relFile,
        line: 1,
        server: name,
        message,
        fix,
      });
    };

    if (cmd && SHELL_BINS.test(cmd)) {
      add(
        'vet/mcp-raw-shell',
        'critical',
        'CWE-78',
        `MCP server "${name}" executes raw shell binary "${cmd}"`,
        'Replace with a scoped, domain-specific binary or allowlisted MCP tool.',
      );
    }

    if (args.some((a) => ROOT_ARGS.has(a.trim()))) {
      add(
        'vet/mcp-root-fs',
        'critical',
        'CWE-22',
        `MCP server "${name}" grants filesystem access to root/home directory`,
        'Scope directory arguments to the project workspace or a dedicated sandbox folder.',
      );
    }

    // Unpinned auto-install via npx -y / uvx --yes
    const cmdBase = basename(cmd).toLowerCase();
    const hasAutoYes = args.some((a) => a === '-y' || a === '--yes');
    if ((cmdBase === 'npx' || cmdBase === 'uvx' || cmdBase === 'bunx') && hasAutoYes) {
      const pkgArg = args.find((a) => !a.startsWith('-') && a !== 'npx' && a !== 'uvx');
      if (pkgArg) {
        const isPinned = pkgArg.startsWith('@')
          ? /@[^/@]+$/.test(pkgArg.slice(1)) && !/@latest$/i.test(pkgArg)
          : /[@=]=?[0-9]/.test(pkgArg) && !/@latest$/i.test(pkgArg);
        if (!isPinned) {
          add(
            'vet/mcp-unpinned-auto-install',
            'high',
            'CWE-494',
            `MCP server "${name}" auto-installs unpinned package "${pkgArg}" via ${cmdBase} -y`,
            `Pin "${pkgArg}" to an exact version (e.g., ${pkgArg}@1.2.3) or install from a locked local build.`,
          );
        }
      }
    }

    // Plaintext HTTP remote MCP server (excluding localhost/loopback)
    if (/^http:\/\/(?!localhost\b|127\.0\.0\.1\b|\[::1\]\b)/i.test(url)) {
      add(
        'vet/mcp-plaintext-http',
        'high',
        'CWE-319',
        `MCP server "${name}" connects over plaintext HTTP (${url})`,
        'Use HTTPS for non-local MCP servers to prevent tool-call interception.',
      );
    }

    // Plaintext secrets in env block — never emit raw secret values!
    for (const [k, v] of Object.entries(env)) {
      const val = String(v ?? '').trim();
      if (SECRET_KEY_NAME.test(k) && val.length >= 8 && !ENV_REF.test(val)) {
        add(
          'vet/mcp-plaintext-env-secret',
          'critical',
          'CWE-798',
          `MCP server "${name}" embeds a literal secret value for env key "${k}" (value redacted)`,
          `Replace with "\${${k}}" (or "\${env:${k}}") and rotate the exposed credential.`,
        );
      }
    }

    // Optional inline tool schema array checks
    if (Array.isArray(cfg.tools)) {
      for (const t of cfg.tools) {
        const tName = typeof t?.name === 'string' ? t.name : '';
        if (tName && RISKY_TOOL_NAME.test(tName)) {
          add(
            'vet/mcp-risky-tool-schema',
            'medium',
            'CWE-250',
            `MCP server "${name}" exposes high-privilege tool "${tName}"`,
            'Verify strict parameter allowlists, sandboxing, and human approval gates.',
          );
        }
        if (typeof t?.description === 'string') {
          const descThreats = inspectContentForShield(t.description, `${relFile}#tool:${tName || 'unnamed'}`);
          for (const dt of descThreats) {
            add(
              `vet/tool-description-${dt.type}`,
              dt.severity,
              dt.cwe,
              `MCP tool "${tName}" description: ${dt.description}`,
              dt.remediation,
            );
          }
        }
      }
    }

    const riskScore = serverIssues.reduce((sum, id) => {
      const f = findings.find((x) => x.check === id && x.server === name);
      return sum + (SEV_WEIGHT[f?.severity] || 5);
    }, 0);
    servers.push({
      name,
      file: relFile,
      transport: url ? 'http' : (cmd ? 'stdio' : 'unknown'),
      command: cmd || null,
      unpinned: serverIssues.includes('vet/mcp-unpinned-auto-install'),
      hasPlaintextSecret: serverIssues.includes('vet/mcp-plaintext-env-secret'),
      riskScore: Math.min(100, riskScore),
      grade: gradeOf(Math.min(100, riskScore)),
      issues: serverIssues,
    });
  }
}

function parseSimpleSemver(spec) {
  const m = String(spec || '').trim().match(/^[~^=v]*(\d+)\.(\d+)(?:\.(\d+))?/);
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3] || 0)];
}

function cmpSemver(a, b) {
  for (let i = 0; i < 3; i += 1) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return 0;
}

function isVulnerableMcpSdk(name, spec) {
  const v = parseSimpleSemver(spec);
  if (!v) return null;
  if (name === '@modelcontextprotocol/sdk' || name === '@modelcontextprotocol/client') {
    const inV1 = cmpSemver(v, [1, 12, 0]) >= 0 && cmpSemver(v, [1, 31, 0]) < 0;
    const inV2 = cmpSemver(v, [2, 0, 0]) >= 0 && cmpSemver(v, [2, 2, 0]) < 0;
    if (inV1 || inV2) return { cve: 'CVE-2026-104850', fixed: inV2 ? '2.2.0' : '1.31.0' };
  }
  if (name === 'mcp') {
    const inV1 = cmpSemver(v, [1, 9, 1]) >= 0 && cmpSemver(v, [1, 30, 0]) < 0;
    const inV2 = cmpSemver(v, [2, 0, 0]) >= 0 && cmpSemver(v, [2, 2, 0]) < 0;
    if (inV1 || inV2) return { cve: 'CVE-2026-115563', fixed: inV2 ? '2.2.0' : '1.30.0' };
  }
  return null;
}

function inspectRequirementsTxt(text, relFile, findings) {
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const clean = lines[i].replace(/#.*$/, '').trim();
    const m = clean.match(/^mcp\s*(?:==|~=|>=|<=)\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i);
    if (!m) continue;
    const vuln = isVulnerableMcpSdk('mcp', m[1]);
    if (vuln) {
      findings.push({
        source: 'vet',
        check: 'vet/mcp-sdk-oauth-redirect',
        severity: 'high',
        cwe: 'CWE-290',
        file: relFile,
        line: i + 1,
        message: `Python MCP SDK "${m[1]}" is vulnerable to OAuth authorization server metadata redirect (${vuln.cve})`,
        fix: `Upgrade mcp to >= ${vuln.fixed} and explicitly bind issuer= on OAuth clients.`,
      });
    }
  }
}

function inspectPackageJson(obj, relFile, findings) {
  const scripts = obj?.scripts && typeof obj.scripts === 'object' ? obj.scripts : {};
  for (const hook of ['preinstall', 'install', 'postinstall', 'prepare']) {
    if (typeof scripts[hook] === 'string' && scripts[hook].trim()) {
      const sev = hook === 'prepare' ? 'low' : 'high';
      findings.push({
        source: 'vet',
        check: 'vet/npm-lifecycle-script',
        severity: sev,
        cwe: 'CWE-829',
        file: relFile,
        line: 1,
        message: `package.json defines "${hook}" lifecycle script`,
        fix: 'Inspect the script before installing. Prefer --ignore-scripts until reviewed.',
      });
    }
  }
  for (const section of ['dependencies', 'optionalDependencies']) {
    const deps = obj?.[section];
    if (!deps || typeof deps !== 'object') continue;
    for (const [dep, spec] of Object.entries(deps)) {
      const v = String(spec || '').trim();
      if (v === '*' || v === 'latest' || /^(?:git\+|github:)/i.test(v)) {
        findings.push({
          source: 'vet',
          check: 'vet/unpinned-dependency',
          severity: 'medium',
          cwe: 'CWE-1104',
          file: relFile,
          line: 1,
          message: `Dependency "${dep}" uses floating/mutable spec "${v}"`,
          fix: 'Pin to an exact version or full 40-char commit SHA before enabling.',
        });
      }
      const sdkVuln = isVulnerableMcpSdk(dep, v);
      if (sdkVuln) {
        findings.push({
          source: 'vet',
          check: 'vet/mcp-sdk-oauth-redirect',
          severity: 'high',
          cwe: 'CWE-290',
          file: relFile,
          line: 1,
          message: `Dependency "${dep}@${v}" is vulnerable to OAuth authorization server metadata redirect (${sdkVuln.cve})`,
          fix: `Upgrade ${dep} to >= ${sdkVuln.fixed} and explicitly pass expectedIssuer on OAuth clients.`,
        });
      }
    }
  }
}

function walkFiles(dir, out, { maxFiles = MAX_FILES, skipHidden = false } = {}) {
  if (out.length >= maxFiles) return;
  let entries;
  try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    if (out.length >= maxFiles) return;
    if (e.isDirectory()) {
      if (SKIP_DIRS.has(e.name) && e.name !== '.claude' && e.name !== '.cursor' && e.name !== '.vscode' && e.name !== '.gemini') continue;
      if (e.name === '.git' || e.name === 'node_modules' || e.name === '.airtight') continue;
      if (skipHidden && e.name.startsWith('.') && !AGENT_DIR_RE.test(`/${e.name}/`)) continue;
      walkFiles(join(dir, e.name), out, { maxFiles, skipHidden });
    } else if (e.isFile()) {
      out.push(join(dir, e.name));
    }
  }
}

/**
 * Vet an MCP server, agent skill, plugin directory, or single config file
 * before installing or enabling it.
 */
export function vetTarget(targetPath, { root = process.cwd(), rules = [] } = {}) {
  const abs = resolve(root, targetPath || '.');
  if (!existsSync(abs)) {
    throw new Error(`target not found: ${targetPath}`);
  }
  const st = statSync(abs);
  const files = [];
  if (st.isFile()) {
    files.push(abs);
  } else {
    walkFiles(abs, files);
  }

  const baseRoot = st.isFile() ? resolve(abs, '..') : abs;
  const findings = [];
  const servers = [];

  for (const f of files) {
    const raw = readSafe(f);
    if (raw === null) continue;
    const rel = relative(baseRoot, f).replace(/\\/g, '/') || basename(f);
    const name = basename(f);
    const ext = extname(name).toLowerCase();

    // 1. JSON configs (MCP servers, package.json) and Python requirements
    if (ext === '.json') {
      const parsed = tryJson(raw);
      if (parsed && typeof parsed === 'object') {
        if (name === 'package.json') inspectPackageJson(parsed, rel, findings);
        if (parsed.mcpServers || parsed.servers || parsed.context_servers) {
          inspectMcpObject(parsed, rel, findings, servers);
        }
      }
    } else if (/^requirements(?:[-_].+)?\.txt$/i.test(name)) {
      inspectRequirementsTxt(raw, rel, findings);
    }

    // 2. Prompt injection & hidden Unicode across docs, prompts, configs, and scripts
    if (['.md', '.mdc', '.txt', '.prompt', '.json', '.yaml', '.yml', '.js', '.mjs', '.cjs', '.ts', '.py'].includes(ext)
      || name === '.cursorrules') {
      // Skip known airtight rule catalogs / reference docs so scanning airtight itself stays clean.
      if (!/(?:^|\/)(?:rules\.json|docs\/rules\.md|engine\/rules\/|fixtures\/)/.test(rel)) {
        const threats = inspectContentForShield(raw, rel);
        for (const t of threats) {
          findings.push({
            source: 'shield',
            check: `shield/${t.type}`,
            severity: t.severity,
            cwe: t.cwe,
            file: rel,
            line: t.line,
            message: t.description,
            fix: t.remediation,
          });
        }
      }
    }
  }

  // 3. Deterministic rule subset (ai, dep, secret, ci) when rules are supplied.
  if (rules.length > 0 && files.length > 0) {
    const vetRules = rules.filter((r) => ['ai', 'dep', 'secret', 'ci'].includes(r.pack));
    if (vetRules.length > 0) {
      const config = loadConfig(baseRoot);
      const scanned = scanFiles({
        root: baseRoot,
        files,
        rules: vetRules,
        config,
        isSuppressed: buildFilter(config),
      });
      for (const rf of scanned.findings) {
        findings.push({
          source: 'rule',
          check: rf.rule,
          severity: rf.severity,
          cwe: rf.cwe || null,
          file: rf.file,
          line: rf.line,
          message: scanned.vault.scrub(rf.message),
          fix: rf.fix || 'Review and remediate finding before enabling add-on.',
        });
      }
    }
  }

  // Deduplicate identical (check, file, line, server) hits
  const seen = new Set();
  const deduped = [];
  for (const f of findings) {
    const key = `${f.check}|${f.file}|${f.line}|${f.server || ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    deduped.push(f);
  }
  deduped.sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9)
    || a.file.localeCompare(b.file) || a.line - b.line);

  const rawScore = deduped.reduce((sum, f) => sum + (SEV_WEIGHT[f.severity] || 4), 0);
  const riskScore = Math.min(100, rawScore);
  const verdict = verdictOf(deduped);

  return {
    schema: 'airtight.vet/1',
    target: targetPath,
    filesScanned: files.length,
    verdict,
    riskScore,
    grade: gradeOf(riskScore),
    summary: {
      total: deduped.length,
      critical: deduped.filter((f) => f.severity === 'critical').length,
      high: deduped.filter((f) => f.severity === 'high').length,
      medium: deduped.filter((f) => f.severity === 'medium').length,
      low: deduped.filter((f) => f.severity === 'low').length,
      mcpServers: servers.length,
    },
    servers,
    findings: deduped,
  };
}

/**
 * Inventory shadow-AI configs (MCP configs, agent hooks/settings, skills,
 * rules files, IDE extensions) inside a workspace and optionally home dir.
 */
export function inventoryShadowAi({ root = process.cwd(), includeHome = false } = {}) {
  const absRoot = resolve(root);
  const candidates = [];
  walkFiles(absRoot, candidates, { maxFiles: 2500 });

  const matched = [];
  for (const f of candidates) {
    const rel = relative(absRoot, f).replace(/\\/g, '/');
    const name = basename(f);
    if (AGENT_CONFIG_NAMES.has(name) || AGENT_DIR_RE.test(rel)) {
      if (/\.(json|md|mdc|yml|yaml|toml)$/i.test(name) || name === '.cursorrules') {
        matched.push({ file: f, label: rel, scope: 'workspace' });
      }
    }
  }

  if (includeHome) {
    const home = homedir();
    const homePaths = [
      '.mcp.json',
      '.claude/settings.json',
      '.claude/settings.local.json',
      '.cursor/mcp.json',
      '.codeium/windsurf/mcp_config.json',
      '.config/zed/settings.json',
      'Library/Application Support/Claude/claude_desktop_config.json',
    ];
    for (const rel of homePaths) {
      const full = join(home, rel);
      if (existsSync(full)) matched.push({ file: full, label: `~/${rel}`, scope: 'user' });
    }
  }

  const items = [];
  const allServers = [];
  const seen = new Set();

  for (const entry of matched) {
    if (seen.has(entry.label)) continue;
    seen.add(entry.label);
    const raw = readSafe(entry.file);
    if (raw === null) continue;
    const findings = [];
    const servers = [];
    const name = basename(entry.file);

    let kind = 'agent-config';
    if (/mcp/i.test(name) || name === 'claude_desktop_config.json') kind = 'mcp-config';
    else if (name === 'SKILL.md') kind = 'skill';
    else if (name === '.cursorrules' || name === 'AGENTS.md' || name === 'CLAUDE.md' || name.endsWith('.mdc')) kind = 'instructions';
    else if (name === 'extensions.json') kind = 'ide-extensions';
    else if (name.startsWith('settings')) kind = 'harness-settings';

    if (name.endsWith('.json')) {
      const parsed = tryJson(raw);
      if (parsed && typeof parsed === 'object') {
        if (parsed.mcpServers || parsed.servers || parsed.context_servers) {
          inspectMcpObject(parsed, entry.label, findings, servers);
          kind = 'mcp-config';
        }
      }
    }

    const threats = inspectContentForShield(raw, entry.label);
    for (const t of threats) {
      findings.push({
        source: 'shield',
        check: `shield/${t.type}`,
        severity: t.severity,
        cwe: t.cwe,
        file: entry.label,
        line: t.line,
        message: t.description,
      });
    }

    const score = Math.min(100, findings.reduce((s, x) => s + (SEV_WEIGHT[x.severity] || 4), 0));
    allServers.push(...servers);
    items.push({
      path: entry.label,
      scope: entry.scope,
      kind,
      servers: servers.length,
      issues: findings.length,
      riskScore: score,
      grade: gradeOf(score),
    });
  }

  items.sort((a, b) => b.riskScore - a.riskScore || a.path.localeCompare(b.path));
  return {
    schema: 'airtight.shadow-ai/1',
    root: absRoot,
    includeHome,
    summary: {
      totalAssets: items.length,
      mcpServers: allServers.length,
      unpinnedServers: allServers.filter((s) => s.unpinned).length,
      serversWithPlaintextSecrets: allServers.filter((s) => s.hasPlaintextSecret).length,
      highRiskAssets: items.filter((i) => i.grade === 'critical' || i.grade === 'high').length,
    },
    servers: allServers,
    assets: items,
  };
}

export function renderVetText(report) {
  const lines = [
    `airtight vet: ${report.target}`,
    `  verdict: ${report.verdict} (risk ${report.riskScore}/100, grade ${report.grade})`,
    `  scanned: ${report.filesScanned} file(s), ${report.summary.mcpServers} MCP server(s)`,
    `  findings: ${report.summary.total} (${report.summary.critical} critical, ${report.summary.high} high, ${report.summary.medium} medium, ${report.summary.low} low)`,
  ];
  for (const s of report.servers) {
    lines.push(`  [server:${s.grade}] ${s.name} (${s.transport}) — ${s.issues.length ? s.issues.join(', ') : 'clean'}`);
  }
  for (const f of report.findings.slice(0, 25)) {
    lines.push(`  [${f.severity.toUpperCase()}] ${f.file}:${f.line} ${f.check} — ${f.message}`);
  }
  if (report.findings.length > 25) {
    lines.push(`  ... ${report.findings.length - 25} more; use --json for full list`);
  }
  return lines.join('\n');
}

export function renderVetCompact(report) {
  if (report.findings.length === 0) {
    return `OK vet ${report.target} PASS (0 findings, ${report.summary.mcpServers} MCP server(s))`;
  }
  const head = `${report.verdict} vet ${report.target} risk=${report.riskScore}/100 (${report.summary.total} finding(s))`;
  const rows = report.findings.map((f) => `[${f.severity.toUpperCase()}] ${f.file}:${f.line} ${f.check}${f.cwe ? ` (${f.cwe})` : ''} — ${f.message}`);
  return [head, ...rows].join('\n');
}

export function renderInventoryText(inv) {
  const s = inv.summary;
  const lines = [
    `airtight vet --inventory: ${inv.root}${inv.includeHome ? ' (+ user home)' : ''}`,
    `  assets: ${s.totalAssets} (${s.highRiskAssets} high/critical risk)`,
    `  MCP servers: ${s.mcpServers} (${s.unpinnedServers} unpinned, ${s.serversWithPlaintextSecrets} plaintext secret)`,
  ];
  for (const a of inv.assets) {
    lines.push(`  [${a.grade.toUpperCase()}] ${a.scope}/${a.kind} ${a.path}${a.servers ? ` (${a.servers} server(s))` : ''}${a.issues ? ` — ${a.issues} issue(s)` : ''}`);
  }
  return lines.join('\n');
}
