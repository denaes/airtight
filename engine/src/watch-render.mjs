// Rendering for `airtight watch`. Markdown is the primary form: the report is
// the deliverable, meant to be pasted into a ticket, a channel or an agent's
// context as is. JSON is the same data for machines.

import { describeCoverage } from './osv.mjs';

const BAND_LABEL = {
  now: 'Now (within 48h)',
  soon: 'This week (within 7 days)',
  planned: 'This month (within 30 days)',
  backlog: 'Backlog (90+ days)',
};
const BAND_ORDER = ['now', 'soon', 'planned', 'backlog'];

const cell = (s) => String(s ?? '').replace(/\|/g, '\\|').replace(/\n/g, ' ');
const pkgRef = (p) => `${p.name}@${p.version}`;
const pct = (x) => (x === null || x === undefined ? 'n/a' : `${(x * 100).toFixed(1)}%`);
const plural = (n, w) => `${n} ${n === 1 ? w : (w.endsWith('y') ? `${w.slice(0, -1)}ies` : `${w}s`)}`;

function verdict(report) {
  const c = report.coverage.advisories;
  const k = report.coverage.components;
  const total = report.summary.advisories + report.summary.lifecycle;
  if (!c.complete || !k.complete) return { icon: '⚠️', text: 'INCOMPLETE: some lookups failed, so some things were not checked. A short list below is not a clean bill of health.' };
  if (!report.coverage.checkedAnything) return { icon: '⚠️', text: 'NOTHING WAS CHECKED: no supported lockfiles, components or infrastructure files were found.' };
  if (total === 0) return { icon: '✅', text: 'No known advisories and no end-of-life components among those checked.' };
  const parts = [];
  if (report.summary.advisories) parts.push(plural(report.summary.advisories, 'CVE advisory'));
  if (report.summary.lifecycle) parts.push(`${report.summary.lifecycle} end-of-life or outdated component${report.summary.lifecycle === 1 ? '' : 's'}`);
  return { icon: '🔴', text: `${parts.join(' and ')} across ${plural(report.summary.packagesAffected, 'item')}.` };
}

export function renderWatchMarkdown(report) {
  const s = report.summary;
  const cov = report.coverage;
  const v = verdict(report);
  const out = [];

  out.push(`# Dependency watch report`);
  out.push('');
  out.push(`Generated ${report.generatedAt} · exposure: **${report.exposure === 'derived' ? 'derived per target from infrastructure files' : `${report.exposure} (set with --exposure)`}** · previous run: ${report.previousRunAt || 'none (first run: everything counts as new)'}`);
  out.push('');
  out.push(`**${v.icon} ${v.text}**`);
  out.push('');

  // ---- summary
  out.push('## Summary');
  out.push('');
  out.push('| | |');
  out.push('|---|---|');
  out.push(`| Targets | ${report.targets.map((t) => t.label).join(', ') || 'none'} |`);
  out.push(`| Packages checked | ${cov.advisories.checked} of ${cov.advisories.packages} |`);
  out.push(`| CVE advisories | ${s.advisories} |`);
  out.push(`| End-of-life / outdated components | ${s.lifecycle} (of ${cov.components.checked} checked) |`);
  out.push(`| By severity | ${['critical', 'high', 'medium', 'low'].filter((k) => s.bySeverity[k]).map((k) => `${s.bySeverity[k]} ${k}`).join(', ') || 'none'} |`);
  out.push(`| Actively exploited (CISA KEV) | ${s.kev} |`);
  if (s.bod2604?.kevTotal) {
    out.push(`| BOD 26-04 posture | ${s.bod2604.compliant ? 'compliant' : `NON-COMPLIANT (${s.bod2604.kevOverdue} overdue KEV)`} · forensic triage required: ${s.bod2604.forensicTriageRequired} |`);
  }
  out.push(`| Past their due date | ${s.overdue} |`);
  out.push(`| No fix published | ${s.noFix} |`);
  if (cov.pins?.enabled) out.push(`| Pin hygiene issues (Terraform/Actions) | ${s.pinIssues ?? 0} |`);
  if (report.portfolio?.targetsTotal > 1) {
    out.push(`| Portfolio coverage | ${report.portfolio.targetsCompleteCoverage}/${report.portfolio.targetsTotal} targets (${report.portfolio.coveragePercent}%) |`);
  }
  out.push(`| New since last run | ${s.new} new, ${s.worsened} worsened, ${s.resolved} resolved |`);
  if (s.suppressed) out.push(`| Suppressed by .airtight/config.json | ${s.suppressed} |`);
  out.push('');

  // ---- action items
  out.push('## Action items: update these first');
  out.push('');
  if (report.actions.length === 0) {
    out.push('_None._');
    out.push('');
  } else {
    for (const band of BAND_ORDER) {
      const list = report.actions.filter((a) => a.band === band);
      if (list.length === 0) continue;
      out.push(`### ${BAND_LABEL[band]}`);
      out.push('');
      for (const a of list) {
        const target = a.upgradeTo ? `upgrade to **${a.upgradeTo}**` : '**no fixed version available**';
        const flags = [
          a.kev ? 'KEV' : null,
          a.overdue ? 'OVERDUE' : null,
          a.isNew ? 'new' : null,
        ].filter(Boolean).map((f) => `\`${f}\``).join(' ');
        const isLife = a.kind === 'lifecycle';
        const reachLabel = !isLife && a.reachable && a.reachable !== 'n/a'
          ? ` · reach: ${a.reachable}${a.reachableEvidence ? ` (${a.reachableEvidence})` : ''}`
          : '';
        out.push(`${a.rank}. **${a.package.name}** ${a.package.version} → ${isLife && !a.upgradeTo ? '**move to a supported release**' : target} ${flags}`.trimEnd());
        out.push(`   - ${a.target} · ${isLife ? `component (${a.state})` : `${a.package.ecosystem} · ${a.direct === true ? 'direct' : a.direct === false ? 'transitive' : 'direct/transitive unknown'} · ${a.scope}${reachLabel}`} · ${a.severity} · due ${a.dueDate}`);
        if (!isLife) out.push(`   - Fixes: ${a.advisories.join(', ')}`);
        out.push(`   - Why this priority: ${a.why.join('; ')}`);
        for (const step of a.steps) out.push(`   - ${step}`);
        out.push(`   - Found in: ${a.lockfiles.join(', ')}`);
      }
      out.push('');
    }
  }

  // ---- what changed
  out.push('## What changed since the last run');
  out.push('');
  const fresh = report.advisories.filter((a) => a.status === 'new');
  const worse = report.advisories.filter((a) => a.status === 'worsened');
  if (report.firstRun) {
    out.push('First run for this state file: every advisory is new. This report is the baseline.');
    out.push('');
  } else if (fresh.length + worse.length + report.delta.resolved.length === 0) {
    out.push('Nothing changed.');
    out.push('');
  } else {
    for (const a of fresh) out.push(`- NEW ${a.advisory} (${a.severity}) in ${pkgRef(a.package)} [${a.target}]`);
    for (const a of worse) out.push(`- WORSE ${a.advisory} in ${pkgRef(a.package)} [${a.target}]: ${a.worsened.join(', ')}`);
    for (const r of report.delta.resolved) out.push(`- RESOLVED ${r.advisory} in ${r.package ? pkgRef(r.package) : '?'} [${r.target}]`);
    out.push('');
  }

  // ---- coverage
  out.push('## Coverage: what was and was not checked');
  out.push('');
  out.push('| Target | Lockfiles | Packages | Result |');
  out.push('|---|---|---|---|');
  for (const t of report.targets) {
    out.push(`| ${cell(t.label)} | ${cell(t.lockfiles.join(', ') || 'none')} | ${t.packages} | ${cell(describeCoverage(t.coverage))} |`);
  }
  out.push('');
  out.push('### Exposure used for ranking');
  out.push('');
  out.push('| Target | Exposure | Basis |');
  out.push('|---|---|---|');
  for (const t of report.targets) {
    const x = t.exposure || { level: 'unknown', source: 'none', evidence: [], evidenceCount: 0 };
    const basis = x.source === 'flag' ? 'set with --exposure'
      : x.source === 'declared' ? 'declared in .airtight/assets.json'
        : x.evidence.length
          ? x.evidence.slice(0, 3).map((ev) => `\`${ev.file}:${ev.line}\` ${ev.what}`).join('; ') + (x.evidenceCount > 3 ? `; and ${x.evidenceCount - 3} more` : '')
          : 'no public ingress found in this repo\'s infrastructure files (not the same as internal)';
    out.push(`| ${cell(t.label)} | ${x.level} | ${cell(basis)} |`);
  }
  out.push('');
  out.push('Exposure is per repo, so a repo with one public service ranks every package in it as internet-facing. It is read from infrastructure files, not checked against what is reachable now. Add `.airtight/assets.json` with `{ "exposure": "internal" }` to declare otherwise.');
  out.push('');
  const e = cov.enrichment;
  out.push(`- Advisory source: OSV. Oldest data used: ${cov.advisories.oldestFetchedAt || 'n/a'}${cov.advisories.offline ? ' (offline run: cache only)' : ''}.`);
  out.push(`- Exploit signals: CISA KEV ${e.kev}${e.kevFetchedAt ? ` (catalog fetched ${e.kevFetchedAt})` : ''}, EPSS ${e.epss}.${e.kev === 'unavailable' || e.epss === 'unavailable' ? ' Ranking is degraded: severity and exposure only.' : ''}`);
  const errs = [...cov.advisories.errors, ...(e.errors || [])];
  if (errs.length) out.push(`- Errors: ${errs.join('; ')}`);
  for (const w of cov.warnings) out.push(`- Warning: ${w}`);
  out.push('');
  if (cov.uncovered.length) {
    out.push('**Present in the repo but NOT read** (these dependencies are unchecked):');
    out.push('');
    for (const u of cov.uncovered) {
      out.push(`- ${u.target}: \`${u.file}\` ${u.reason === 'no-lockfile' ? '(package.json with no lockfile: nothing is pinned)' : u.reason === 'unparsed' ? '(lockfile found but no packages could be read from it)' : `(${u.ecosystem}, not supported yet)`}`);
    }
    out.push('');
  }
  const k = cov.components;
  if (k.enabled) {
    out.push(`- Components (runtimes, images, Terraform-declared services): ${k.checked} of ${k.found} found were checked against ${k.source}${k.oldestFetchedAt ? `, data from ${k.oldestFetchedAt}` : ''}. This is lifecycle data (end of life, extended support, patch lag), not a CVE match.`);
    if (k.errors.length) out.push(`- Component lookup errors: ${k.errors.join('; ')}`);
    out.push('');
    if (k.unresolved.length) {
      out.push('**Found but NOT checked** (version could not be resolved, or no data):');
      out.push('');
      for (const u of k.unresolved) out.push(`- ${u.target}: \`${u.file}:${u.line}\` ${u.what}: ${u.reason}`);
      out.push('');
    }
    if (k.unmapped.length) {
      out.push(`**Images not mapped to an end-of-life product (not checked):** ${k.unmapped.join(', ')}`);
      out.push('');
    }
  }
  out.push('**Out of scope for this tool:**');
  out.push('');
  for (const n of cov.notCovered) out.push(`- ${n}`);
  out.push('');

  // ---- portfolio & concentration
  if (report.portfolio && (report.portfolio.targetsTotal > 1 || report.portfolio.sharedRisks.length > 0)) {
    out.push('## Portfolio & vendor concentration');
    out.push('');
    out.push(`- Targets with complete coverage: ${report.portfolio.targetsCompleteCoverage}/${report.portfolio.targetsTotal} (${report.portfolio.coveragePercent}%)`);
    out.push(`- EOL / outdated components: ${report.portfolio.eolComponents} · Overdue KEV: ${report.portfolio.overdueKev} · Forensic triage required: ${report.portfolio.forensicTriageRequired}`);
    out.push('');
    if (report.portfolio.sharedRisks.length > 0) {
      out.push('| Kind | Dependency / Control Plane | Targets | Severity |');
      out.push('|---|---|---:|---|');
      for (const sr of report.portfolio.sharedRisks) {
        out.push(`| ${cell(sr.kind)} | ${cell(sr.name)} | ${sr.targetCount} (${cell(sr.targets.join(', '))}) | ${sr.severity} |`);
      }
      out.push('');
    }
  }

  // ---- pins
  if (Array.isArray(report.pins) && report.pins.length > 0) {
    out.push('## Pin hygiene: Terraform & GitHub Actions');
    out.push('');
    out.push('| Severity | Kind | Target | Location | Issue | Fix |');
    out.push('|---|---|---|---|---|---|');
    for (const p of report.pins.slice(0, 40)) {
      out.push(`| ${p.severity} | ${cell(p.kind)} | ${cell(p.ref)} | \`${cell(p.file)}:${p.line}\` | ${cell(p.issue)} | ${cell(p.fix)} |`);
    }
    if (report.pins.length > 40) out.push(`| | | | | | _${report.pins.length - 40} more in JSON output_ |`);
    out.push('');
  }

  // ---- no fix
  const nofix = report.advisories.filter((a) => a.kind === 'advisory' && !a.fixedIn);
  if (nofix.length) {
    out.push('## No fixed version published');
    out.push('');
    for (const a of nofix) out.push(`- ${a.advisory} in ${pkgRef(a.package)} (${a.severity}, ${a.target}): ${a.summary}`);
    out.push('');
  }

  // ---- detail
  out.push('## Advisory detail');
  out.push('');
  if (report.advisories.length === 0) out.push('_None._');
  else {
    out.push('| Due | Sev | Advisory | Package | Fixed in | EPSS | KEV | Path | Reach | Status |');
    out.push('|---|---|---|---|---|---|---|---|---|---|');
    for (const a of report.advisories) {
      const ids = [a.advisory, ...(a.cve && a.cve !== a.advisory ? [a.cve] : [])].join(' / ');
      out.push(`| ${a.dueDate} | ${a.severity} | ${cell(ids)} | ${cell(pkgRef(a.package))} | ${a.fixedIn || 'none'} | ${pct(a.epss)} | ${a.kev ? 'yes' : 'no'} | ${a.kind === 'lifecycle' ? 'component' : a.direct === true ? 'direct' : a.direct === false ? 'transitive' : '?'} | ${a.reachable || 'unknown'} | ${a.status}${a.overdue ? ', overdue' : ''} |`);
    }
    out.push('');
    for (const a of report.advisories) {
      out.push(`- **${a.advisory}** ${pkgRef(a.package)}${a.kind === 'lifecycle' ? ` (${a.lockfile})` : ''}: ${a.summary}${a.cwe ? ` (${a.cwe})` : ''}${a.references[0] ? ` <${a.references[0]}>` : ''}`);
    }
  }
  out.push('');

  // ---- method
  out.push('## How to read this');
  out.push('');
  out.push('- Priority comes from severity, then EPSS and CISA KEV, then exposure (see above), and is relaxed for dev-only dependencies. Due dates run from the day an advisory was first seen by this state file.');
  out.push('- **Reachability is import-level only.** `imported-prod` means a direct import was found in non-test source, `imported-test-only` only in tests, `transitive-only` means not directly imported (it may still be called by a parent dependency), `not-imported` means no static import was matched, and `unknown` means no source was scanned or mapping is positive-only. No call-graph analysis is done.');
  out.push('- Re-run on a schedule: new advisories are published against lockfiles that did not change.');
  out.push('');

  return out.join('\n');
}

export function renderWatchJson(report) {
  return JSON.stringify(report, null, 2);
}

/** A few lines for a terminal or a chat message. */
export function renderWatchText(report) {
  const v = verdict(report);
  const s = report.summary;
  const lines = [`${v.icon} ${v.text}`];
  lines.push(`  ${s.advisories} CVE advisories · ${s.lifecycle} lifecycle · ${s.kev} KEV · ${s.overdue} overdue · ${s.new} new · ${s.worsened} worsened · ${s.resolved} resolved`);
  lines.push(`  ${describeCoverage({ ...report.coverage.advisories, total: report.coverage.advisories.packages })}`);
  for (const a of report.actions.slice(0, 10)) {
    lines.push(`  ${a.rank}. [${a.band}] ${a.package.name}@${a.package.version} -> ${a.upgradeTo || 'no fix'} (${a.severity}${a.kev ? ', KEV' : ''}, due ${a.dueDate})`);
  }
  if (report.actions.length > 10) lines.push(`  ... ${report.actions.length - 10} more; use --format markdown for the full report`);
  return lines.join('\n');
}
