// Supply-chain pin hygiene scanner for Terraform providers/modules and
// GitHub Actions workflows.
//
// This closes a documented `airtight watch` coverage gap: it checks whether
// external Terraform providers, modules, and GitHub Actions / reusable
// workflows are pinned safely. It does NOT match them to CVEs.

import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { parse as parseYaml } from 'yaml';
import { SKIP_DIRS } from './lockfile.mjs';
import { parseBlocks, stripComments } from './hcl.mjs';

const MAX_BYTES = 512 * 1024;
const SHA40 = /^[0-9a-f]{40}$/i;

function walk(dir, out, skipSet) {
  let entries;
  try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    if (e.isDirectory()) {
      if (skipSet.has(e.name)) continue;
      walk(join(dir, e.name), out, skipSet);
    } else if (e.isFile()) {
      out.push(join(dir, e.name));
    }
  }
}

function readSafe(file) {
  try {
    return statSync(file).size > MAX_BYTES ? null : readFileSync(file, 'utf8');
  } catch {
    return null;
  }
}

function scanTerraformPins(tfFiles, rootDir, lockDirs, findings) {
  let providerCount = 0;
  let moduleCount = 0;

  for (const file of tfFiles) {
    const raw = readSafe(file);
    if (!raw) continue;
    const rel = relative(rootDir, file).replace(/\\/g, '/');
    const blocks = parseBlocks(raw);

    // 1. Modules
    for (const b of blocks) {
      if (b.type !== 'module') continue;
      const srcAttr = b.attrs.get('source');
      if (!srcAttr) continue;
      const source = srcAttr.raw.replace(/^"|"$/g, '').trim();
      if (/^\.\.?\//.test(source)) continue; // local path module
      moduleCount += 1;

      if (/^(?:git::|github\.com\/|gitlab\.com\/|bitbucket\.org\/)/.test(source)) {
        const refMatch = source.match(/[?&]ref=([^&#]+)/);
        if (!refMatch) {
          findings.push({
            kind: 'terraform-module',
            name: b.labels[0] || source,
            ref: source,
            issue: 'unpinned-git',
            severity: 'high',
            file: rel,
            line: srcAttr.line,
            fix: 'Append ?ref=<40-char-commit-sha> to the module source.',
          });
        } else if (!SHA40.test(refMatch[1])) {
          findings.push({
            kind: 'terraform-module',
            name: b.labels[0] || source,
            ref: `${source}`,
            issue: 'mutable-git-ref',
            severity: 'high',
            file: rel,
            line: srcAttr.line,
            fix: `Pin ref=${refMatch[1]} to a full 40-character commit SHA.`,
          });
        }
        continue;
      }

      // Registry module: require explicit version constraint.
      const verAttr = b.attrs.get('version');
      if (!verAttr) {
        findings.push({
          kind: 'terraform-module',
          name: b.labels[0] || source,
          ref: source,
          issue: 'missing-version',
          severity: 'medium',
          file: rel,
          line: srcAttr.line,
          fix: 'Add an explicit version constraint (e.g. version = "5.8.1" or "~> 5.8").',
        });
      } else {
        const ver = verAttr.raw.replace(/^"|"$/g, '').trim();
        if (/^(?:\*|>=)/.test(ver) && !/,/.test(ver)) {
          findings.push({
            kind: 'terraform-module',
            name: b.labels[0] || source,
            ref: `${source} (${ver})`,
            issue: 'unbounded-version',
            severity: 'medium',
            file: rel,
            line: verAttr.line,
            fix: `Bound version constraint "${ver}" (use exact or "~> X.Y").`,
          });
        }
      }
    }

    // 2. required_providers inside terraform { ... } blocks
    const clean = stripComments(raw);
    const lines = clean.split('\n');
    let inTf = false;
    let inReqProv = false;
    let tfDepth = 0;
    let rpDepth = 0;
    let provName = null;
    let provLine = 0;
    let provBody = '';
    let provDepth = 0;
    let hasRequiredProvidersInDir = false;

    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (!inTf && /^\s*terraform\s*\{/.test(line)) {
        inTf = true;
        tfDepth = 1;
        continue;
      }
      if (!inTf) continue;

      if (inReqProv && provName) {
        provBody += `${line}\n`;
        const delta = (line.match(/\{/g) || []).length - (line.match(/\}/g) || []).length;
        provDepth += delta;
        if (provDepth <= 0) {
          providerCount += 1;
          const verM = provBody.match(/\bversion\s*=\s*"([^"]+)"/);
          if (!verM) {
            findings.push({
              kind: 'terraform-provider',
              name: provName,
              ref: provName,
              issue: 'missing-version',
              severity: 'medium',
              file: rel,
              line: provLine,
              fix: `Pin provider "${provName}" with a version constraint and commit .terraform.lock.hcl.`,
            });
          } else if (/^(?:\*|>=)/.test(verM[1].trim()) && !/,/.test(verM[1])) {
            findings.push({
              kind: 'terraform-provider',
              name: provName,
              ref: `${provName} (${verM[1].trim()})`,
              issue: 'unbounded-version',
              severity: 'low',
              file: rel,
              line: provLine,
              fix: `Tighten provider "${provName}" constraint "${verM[1].trim()}" (e.g. "~> X.Y").`,
            });
          }
          provName = null;
          provBody = '';
        }
        continue;
      }

      if (!inReqProv && /^\s*required_providers\s*\{/.test(line)) {
        inReqProv = true;
        hasRequiredProvidersInDir = true;
        rpDepth = 1;
        continue;
      }

      if (inReqProv) {
        const startProv = line.match(/^\s*([A-Za-z0-9_-]+)\s*=\s*\{/);
        if (startProv) {
          provName = startProv[1];
          provLine = i + 1;
          provBody = `${line}\n`;
          provDepth = (line.match(/\{/g) || []).length - (line.match(/\}/g) || []).length;
          if (provDepth <= 0) {
            providerCount += 1;
            const verM = provBody.match(/\bversion\s*=\s*"([^"]+)"/);
            if (!verM) {
              findings.push({
                kind: 'terraform-provider',
                name: provName,
                ref: provName,
                issue: 'missing-version',
                severity: 'medium',
                file: rel,
                line: provLine,
                fix: `Pin provider "${provName}" with a version constraint and commit .terraform.lock.hcl.`,
              });
            }
            provName = null;
            provBody = '';
          }
          continue;
        }
        const delta = (line.match(/\{/g) || []).length - (line.match(/\}/g) || []).length;
        rpDepth += delta;
        if (rpDepth <= 0) inReqProv = false;
        continue;
      }

      const delta = (line.match(/\{/g) || []).length - (line.match(/\}/g) || []).length;
      tfDepth += delta;
      if (tfDepth <= 0) inTf = false;
    }

    if (hasRequiredProvidersInDir) {
      const dir = file.slice(0, Math.max(file.lastIndexOf('/'), file.lastIndexOf('\\')));
      if (!lockDirs.has(dir)) {
        lockDirs.add(`MISSING:${dir}`);
        findings.push({
          kind: 'terraform-provider',
          name: '.terraform.lock.hcl',
          ref: rel,
          issue: 'missing-lockfile',
          severity: 'medium',
          file: rel,
          line: 1,
          fix: 'Run `terraform init` and commit `.terraform.lock.hcl` to pin provider checksums.',
        });
      }
    }
  }

  return { providers: providerCount, modules: moduleCount };
}

function scanWorkflowPins(wfFiles, rootDir, findings) {
  let actionCount = 0;

  for (const file of wfFiles) {
    const raw = readSafe(file);
    if (!raw) continue;
    const rel = relative(rootDir, file).replace(/\\/g, '/');
    let doc;
    try { doc = parseYaml(raw); } catch { continue; }
    if (!doc || typeof doc !== 'object' || !doc.jobs || typeof doc.jobs !== 'object') continue;
    const rawLines = raw.split('\n');
    const findLine = (needle) => {
      const idx = rawLines.findIndex((l) => l.includes(needle));
      return idx >= 0 ? idx + 1 : 1;
    };

    for (const [jobName, job] of Object.entries(doc.jobs)) {
      if (!job || typeof job !== 'object') continue;

      if (typeof job.uses === 'string' && !job.uses.startsWith('./')) {
        actionCount += 1;
        const at = job.uses.lastIndexOf('@');
        const ref = at >= 0 ? job.uses.slice(at + 1) : '';
        if (!SHA40.test(ref)) {
          findings.push({
            kind: 'github-workflow',
            name: jobName,
            ref: job.uses,
            issue: 'mutable-ref',
            severity: 'high',
            file: rel,
            line: findLine(job.uses),
            fix: 'Pin reusable workflow call to a full 40-character commit SHA.',
          });
        }
      }

      if (!Array.isArray(job.steps)) continue;
      for (const step of job.steps) {
        if (!step || typeof step.uses !== 'string') continue;
        if (step.uses.startsWith('./') || step.uses.startsWith('docker://')) continue;
        actionCount += 1;
        const at = step.uses.lastIndexOf('@');
        const ref = at >= 0 ? step.uses.slice(at + 1) : '';
        if (!SHA40.test(ref)) {
          const firstParty = /^(?:actions|github)\//.test(step.uses);
          findings.push({
            kind: 'github-action',
            name: step.uses.split('@')[0],
            ref: step.uses,
            issue: 'mutable-ref',
            severity: firstParty ? 'medium' : 'high',
            file: rel,
            line: findLine(step.uses),
            fix: `Pin "${step.uses}" to a full 40-character commit SHA.`,
          });
        }
      }
    }
  }

  return { actions: actionCount };
}

/**
 * Scan a directory for Terraform provider/module and GitHub Actions pin hygiene.
 * Returns { findings, coverage: { providers, modules, actions, issues } }.
 */
export function scanPins(rootDir) {
  const absRoot = resolve(rootDir);
  const skipForWalk = new Set([...SKIP_DIRS]);
  // Do NOT skip .github when scanning workflow files!
  skipForWalk.delete('.github');

  const allFiles = [];
  walk(absRoot, allFiles, skipForWalk);

  const tfFiles = [];
  const wfFiles = [];
  const lockDirs = new Set();

  for (const f of allFiles) {
    const norm = f.replace(/\\/g, '/');
    if (norm.endsWith('.terraform.lock.hcl')) {
      lockDirs.add(f.slice(0, Math.max(f.lastIndexOf('/'), f.lastIndexOf('\\'))));
    } else if (norm.endsWith('.tf')) {
      tfFiles.push(f);
    } else if (/\/\.github\/workflows\/[^/]+\.ya?ml$/i.test(norm)) {
      wfFiles.push(f);
    }
  }

  const findings = [];
  const tf = scanTerraformPins(tfFiles, absRoot, lockDirs, findings);
  const wf = scanWorkflowPins(wfFiles, absRoot, findings);

  return {
    findings,
    coverage: {
      providers: tf.providers,
      modules: tf.modules,
      actions: wf.actions,
      issues: findings.length,
    },
  };
}
