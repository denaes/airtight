// Output rendering. Every path out of the engine funnels through here, and
// every path scrubs through the vault before returning a string.

import { describeCoverage } from './osv.mjs';

const PRIORITY_ORDER = ['P0', 'P1', 'P2', 'P3'];

/**
 * The advisory coverage line. Shown whenever advisories were looked up, and
 * loudly when the lookup was incomplete: a clean-looking report that did not
 * actually check is the failure this exists to prevent.
 */
function coverageLine(meta) {
  const c = meta?.advisories;
  if (!c) return null;
  return `${c.complete ? '' : '!! '}${describeCoverage(c)}`;
}

export function renderJson({ findings, vault, meta }) {
  const payload = vault.scrubDeep({ version: 1, ...meta, findings });
  return JSON.stringify(payload, null, 2);
}

export function renderText({ findings, vault, meta }) {
  const baselineNote = meta?.baselineIgnored ? ` (${meta.baselineIgnored} baseline finding(s) ignored)` : '';
  if (findings.length === 0) {
    const cov = coverageLine(meta);
    return vault.scrub(`airtight: no findings in ${meta.filesScanned} file(s)${baselineNote}.${cov ? `\n${cov}` : ''}`);
  }

  const byFile = new Map();
  for (const f of findings) {
    if (!byFile.has(f.file)) byFile.set(f.file, []);
    byFile.get(f.file).push(f);
  }

  const out = [];
  const counts = tally(findings);
  out.push(`airtight: ${findings.length} finding(s) in ${byFile.size} file(s) (${counts})${baselineNote}.`);
  out.push('');

  for (const [file, group] of byFile) {
    out.push(file);
    for (const f of group) {
      const cwe = f.cwe ? ` · ${f.cwe}` : '';
      out.push(`  L${f.line} [${f.priority}] ${f.rule}${cwe} · ${f.severity}/${f.confidence}`);
      out.push(`       ${f.message}`);
      out.push(`       ${f.snippet}`);
      if (f.taintPath) {
        out.push(`       taint: ${f.taintPath}`);
      }
      out.push(`       fix: ${f.fix}`);
    }
    out.push('');
  }

  const covText = coverageLine(meta);
  if (covText) out.push(covText);
  return vault.scrub(out.join('\n').trimEnd());
}

export function renderCompact({ findings, vault, meta, fixableRules = null }) {
  const baselineNote = meta?.baselineIgnored ? ` (${meta.baselineIgnored} baselined)` : '';
  if (findings.length === 0) {
    const cov0 = coverageLine(meta);
    return vault.scrub(`OK 0 findings (${meta?.filesScanned ?? 0} files)${baselineNote}${cov0 ? `\n${cov0}` : ''}`);
  }

  const byFile = new Set(findings.map((f) => f.file));
  const counts = tally(findings);
  const out = [
    `FAIL ${findings.length} finding(s) in ${byFile.size} file(s) (${counts})${baselineNote}`,
  ];

  for (const f of findings) {
    const cwe = f.cwe ? ` (${f.cwe})` : '';
    const taint = f.taintPath ? ` [taint: ${f.taintPath}]` : '';
    const fixable = (f.fixAvailable || (fixableRules && fixableRules.has(f.rule))) ? ' [FIXABLE]' : '';
    out.push(`[${f.priority}/${f.severity.toUpperCase()}] ${f.file}:${f.line} ${f.rule}${cwe}${taint}${fixable} — ${f.fix}`);
  }

  const covCompact = coverageLine(meta);
  if (covCompact) out.push(covCompact);
  return vault.scrub(out.join('\n'));
}

function tally(findings) {
  const counts = {};
  for (const f of findings) counts[f.priority] = (counts[f.priority] ?? 0) + 1;
  return PRIORITY_ORDER.filter((p) => counts[p]).map((p) => `${counts[p]} ${p}`).join(', ');
}

