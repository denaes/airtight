// The control register.
//
// CONTROLS.md is prose for humans; .airtight/controls.json is its machine
// form. One entry per control, carrying the statement, the rules that verify
// it, and its mapping into each compliance framework.
//
// The claim this structure exists to support: a control whose verification
// points at a deterministic rule is proven at every commit, with a failing
// file and line when it breaks. Compliance platforms check that a policy
// document exists and a console setting is toggled. This checks the code.

import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { matchesGlob } from './glob.mjs';

export const CONTROLS_PATH = '.airtight/controls.json';
const WATCH_STATE_PATH = '.airtight/watch-state.json';

export const CONTROL_STATUSES = ['enforced', 'partial', 'planned', 'not-applicable'];

/**
 * holding       every rule verifier is clean
 * failing       at least one rule verifier produced findings
 * unverifiable  the control declares no rule verifier, so the engine cannot
 *               speak to it. Reported distinctly from holding, because
 *               "nothing checked this" and "this was checked and passed" are
 *               the two claims an auditor most needs told apart.
 * broken        a verifier names a rule that does not exist
 */
export const VERDICTS = ['holding', 'failing', 'unverifiable', 'broken'];

export function loadControls(root) {
  const path = join(root, CONTROLS_PATH);
  if (!existsSync(path)) return { schemaVersion: 1, controls: [] };
  try {
    const parsed = JSON.parse(readFileSync(path, 'utf8'));
    return { schemaVersion: parsed.schemaVersion ?? 1, controls: parsed.controls ?? [] };
  } catch (err) {
    throw new Error(`${CONTROLS_PATH} is not valid JSON: ${err.message}`);
  }
}

const ruleRefs = (control) => (control.verification ?? [])
  .filter((v) => typeof v === 'string' && v.startsWith('rule:'))
  .map((v) => v.slice(5));

const otherRefs = (control) => (control.verification ?? [])
  .filter((v) => typeof v === 'string' && !v.startsWith('rule:'));

/**
 * Verify every control against a set of findings.
 *
 * `knownRuleIds` is not optional and not cosmetic. A verifier naming a rule
 * that does not exist matches nothing, produces no findings, and would
 * otherwise report the control as holding. That is the compliance version of
 * a rule that silently never fires, and it is worse, because the output is an
 * assurance someone signs their name to.
 */
export function verifyControls(controls, findings, knownRuleIds) {
  const known = knownRuleIds instanceof Set ? knownRuleIds : new Set(knownRuleIds);

  return controls.map((control) => {
    const refs = ruleRefs(control);
    const manual = otherRefs(control);

    const unknown = refs.filter((ref) => (ref.includes('*')
      ? ![...known].some((id) => matchesGlob(id, ref))
      : !known.has(ref)));

    if (unknown.length) {
      return {
        id: control.id,
        name: control.name,
        verdict: 'broken',
        reason: `verification names ${unknown.length === 1 ? 'a rule' : 'rules'} that do not exist: ${unknown.join(', ')}`,
        failures: [],
        manual,
      };
    }

    if (refs.length === 0) {
      return {
        id: control.id,
        name: control.name,
        verdict: 'unverifiable',
        reason: manual.length
          ? `no rule verifier; relies on ${manual.join(', ')}`
          : 'no verification declared',
        failures: [],
        manual,
      };
    }

    const failures = findings.filter((f) =>
      refs.some((ref) => (ref.includes('*') ? matchesGlob(f.rule, ref) : f.rule === ref)));

    return {
      id: control.id,
      name: control.name,
      verdict: failures.length ? 'failing' : 'holding',
      reason: failures.length
        ? `${failures.length} finding(s) from ${refs.join(', ')}`
        : `clean against ${refs.join(', ')}`,
      failures: failures.map((f) => ({ rule: f.rule, at: `${f.file}:${f.line}`, severity: f.severity })),
      manual,
    };
  });
}

/**
 * Project the register onto one framework. This is why the register exists in
 * this shape: SOC 2, ISO 27001 and PCI are largely the same controls under
 * different numbering, so the work is mapping once and rendering many times.
 */
export function frameworkCoverage(controls, framework, results) {
  const byId = new Map(results.map((r) => [r.id, r]));
  const coverage = new Map();

  for (const control of controls) {
    for (const ref of control.frameworks?.[framework] ?? []) {
      if (!coverage.has(ref)) coverage.set(ref, []);
      coverage.get(ref).push({
        control: control.id,
        status: control.status,
        verdict: byId.get(control.id)?.verdict ?? 'unverifiable',
      });
    }
  }

  return [...coverage.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([ref, entries]) => ({
      reference: ref,
      controls: entries,
      // A framework reference is only satisfied when every control mapped to
      // it is both declared enforced and verified holding. Either half alone
      // is a claim without evidence.
      satisfied: entries.every((e) => e.status === 'enforced' && e.verdict === 'holding'),
    }));
}

export function frameworksIn(controls) {
  const out = new Set();
  for (const c of controls) for (const f of Object.keys(c.frameworks ?? {})) out.add(f);
  return [...out].sort();
}

/**
 * Summarize persisted watch-state.json for compliance evidence export.
 * Fails open and returns null when no watch state exists.
 */
export function summarizeWatchState(root) {
  const path = join(root, WATCH_STATE_PATH);
  if (!existsSync(path)) return null;
  try {
    const state = JSON.parse(readFileSync(path, 'utf8'));
    if (!state || typeof state.targets !== 'object' || !state.targets) return null;
    let total = 0;
    let kev = 0;
    let critical = 0;
    let high = 0;
    let noFix = 0;
    for (const target of Object.values(state.targets)) {
      const advs = target?.advisories || {};
      for (const a of Object.values(advs)) {
        total += 1;
        if (a?.kev) kev += 1;
        if (a?.severity === 'critical') critical += 1;
        else if (a?.severity === 'high') high += 1;
        if (!a?.fixedIn && !String(a?.advisory || '').startsWith('lifecycle:')) noFix += 1;
      }
    }
    return {
      updatedAt: state.updatedAt || null,
      targets: Object.keys(state.targets).length,
      trackedAdvisories: total,
      kev,
      critical,
      high,
      noFix,
    };
  } catch {
    return null;
  }
}

/**
 * Export compliance controls evidence package in json, csv, or markdown format.
 */
export function exportControls(root, { format = 'json', framework = 'all', findings = [], rules = [], watchSummary } = {}) {
  const loaded = loadControls(root);
  const knownRuleIds = new Set(rules.map((r) => r.id));
  const verified = verifyControls(loaded.controls, findings, knownRuleIds);
  const byId = new Map(verified.map((v) => [v.id, v]));
  const watch = watchSummary === undefined ? summarizeWatchState(root) : watchSummary;

  let availableFrameworks = frameworksIn(loaded.controls);
  if (framework !== 'all') {
    availableFrameworks = availableFrameworks.filter((f) => f.toLowerCase() === framework.toLowerCase());
  }

  const frameworkReports = {};
  for (const fw of availableFrameworks) {
    frameworkReports[fw] = frameworkCoverage(loaded.controls, fw, verified);
  }

  const exportData = {
    exportedAt: new Date().toISOString(),
    schemaVersion: loaded.schemaVersion,
    summary: {
      totalControls: loaded.controls.length,
      holding: verified.filter((v) => v.verdict === 'holding').length,
      failing: verified.filter((v) => v.verdict === 'failing').length,
      unverifiable: verified.filter((v) => v.verdict === 'unverifiable').length,
      broken: verified.filter((v) => v.verdict === 'broken').length,
    },
    controls: loaded.controls.map((c) => {
      const v = byId.get(c.id);
      return {
        id: c.id,
        name: c.name,
        status: c.status,
        verdict: v?.verdict ?? 'unverifiable',
        reason: v?.reason ?? '',
        frameworks: c.frameworks ?? {},
        verification: c.verification ?? [],
        failures: v?.failures ?? [],
      };
    }),
    frameworkCoverage: frameworkReports,
    ...(watch ? { watchSummary: watch } : {}),
  };

  if (format === 'json') {
    return JSON.stringify(exportData, null, 2);
  }

  if (format === 'csv') {
    const rows = [
      ['Control ID', 'Name', 'Status', 'Verdict', 'Frameworks', 'Rule Verification', 'Reason'],
    ];
    for (const c of exportData.controls) {
      const fwStr = Object.entries(c.frameworks).map(([k, v]) => `${k}:${v.join(',')}`).join('; ');
      rows.push([
        c.id,
        `"${c.name.replace(/"/g, '""')}"`,
        c.status,
        c.verdict,
        `"${fwStr}"`,
        `"${c.verification.join(', ')}"`,
        `"${c.reason.replace(/"/g, '""')}"`,
      ]);
    }
    return rows.map((r) => r.join(',')).join('\n');
  }

  const lines = [
    '# Airtight Compliance Control Register Evidence Export',
    `Generated: ${exportData.exportedAt}`,
    '',
    '## Posture Summary',
    `- Total Controls: ${exportData.summary.totalControls}`,
    `- Holding (Verified in Code): ${exportData.summary.holding}`,
    `- Failing: ${exportData.summary.failing}`,
    `- Unverifiable: ${exportData.summary.unverifiable}`,
    ...(watch ? [
      '',
      '## Dependency Watch Snapshot',
      `- Last run: ${watch.updatedAt || 'unknown'} (${watch.targets} target(s))`,
      `- Tracked advisories: ${watch.trackedAdvisories} (${watch.critical} critical, ${watch.high} high, ${watch.kev} KEV, ${watch.noFix} no fix)`,
    ] : []),
    '',
    '## Control Evidence',
    '| Control ID | Name | Status | Verdict | Verification |',
    '|---|---|---|---|---|',
  ];
  for (const c of exportData.controls) {
    lines.push(`| \`${c.id}\` | ${c.name} | ${c.status} | **${c.verdict}** | \`${c.verification.join(', ') || 'manual'}\` |`);
  }
  return lines.join('\n');
}
