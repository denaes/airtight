// Incremental Git Diff Security Scanner (airtight diff / airtight_check_diff).
//
// Evaluates ONLY uncommitted working-tree or staged git diff hunks (plus untracked
// files when scanning working tree) so coding agents can verify their own edits
// in milliseconds without noise from pre-existing legacy debt.

import { execFileSync } from 'node:child_process';
import { statSync } from 'node:fs';
import { relative, resolve } from 'node:path';
import { scanFiles } from './scan.mjs';
import { applySeverityOverrides } from './config.mjs';
import { FIXERS, applyFixes } from './fix.mjs';

/**
 * Parse unified=0 git diff output into a Map of relative file path -> array of { start, end } line ranges.
 */
export function parseUnifiedZeroDiff(diffText) {
  const fileRanges = new Map();
  let currentFile = null;

  for (const rawLine of diffText.split('\n')) {
    const line = rawLine.replace(/\r$/, '');
    if (line.startsWith('+++ ')) {
      const target = line.slice(4).trim();
      if (target === '/dev/null') {
        currentFile = null;
      } else {
        currentFile = target.startsWith('b/') ? target.slice(2) : target;
      }
      continue;
    }

    if (currentFile && line.startsWith('@@ ')) {
      // Format: @@ -oldStart[,oldCount] +newStart[,newCount] @@
      const match = /^@@\s+-[0-9]+(?:,[0-9]+)?\s+\+([0-9]+)(?:,([0-9]+))?\s+@@/.exec(line);
      if (match) {
        const start = Number.parseInt(match[1], 10);
        const count = match[2] !== undefined ? Number.parseInt(match[2], 10) : 1;
        if (count > 0) {
          if (!fileRanges.has(currentFile)) fileRanges.set(currentFile, []);
          fileRanges.get(currentFile).push({ start, end: start + count - 1 });
        }
      }
    }
  }

  return fileRanges;
}

/**
 * Collect modified files and their added/modified line ranges from git.
 */
export function getDiffLineRanges(root, { staged = false, ref = null, base = null, paths = [] } = {}) {
  const rangesByAbsPath = new Map();

  const addRange = (absPath, range) => {
    try {
      if (!statSync(absPath).isFile()) return;
    } catch {
      return;
    }
    if (!rangesByAbsPath.has(absPath)) rangesByAbsPath.set(absPath, []);
    rangesByAbsPath.get(absPath).push(range);
  };

  let diffOutput = '';
  try {
    if (staged) {
      diffOutput = execFileSync('git', ['diff', '--staged', '--unified=0', '--no-color'], {
        cwd: root,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } else if (base) {
      diffOutput = execFileSync('git', ['diff', '--unified=0', '--no-color', `${base}...HEAD`], {
        cwd: root,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } else if (ref) {
      diffOutput = execFileSync('git', ['diff', '--unified=0', '--no-color', ref], {
        cwd: root,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } else {
      try {
        diffOutput = execFileSync('git', ['diff', '--unified=0', '--no-color', 'HEAD'], {
          cwd: root,
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'pipe'],
        });
      } catch {
        // Fallback for repositories with no initial commit yet
        const unstaged = execFileSync('git', ['diff', '--unified=0', '--no-color'], {
          cwd: root,
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        const cached = execFileSync('git', ['diff', '--staged', '--unified=0', '--no-color'], {
          cwd: root,
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        diffOutput = `${unstaged}\n${cached}`;
      }
    }
  } catch (err) {
    const msg = err.stderr ? err.stderr.toString().trim() : err.message;
    throw new Error(`git diff failed: ${msg}`);
  }

  const parsed = parseUnifiedZeroDiff(diffOutput);
  for (const [relPath, ranges] of parsed.entries()) {
    const abs = resolve(root, relPath);
    for (const r of ranges) addRange(abs, r);
  }

  // Include untracked files when scanning local working tree (not --staged or --base PR comparisons)
  if (!staged && !base) {
    try {
      const untrackedOut = execFileSync('git', ['ls-files', '--others', '--exclude-standard'], {
        cwd: root,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      for (const rel of untrackedOut.split('\n').map((s) => s.trim()).filter(Boolean)) {
        const abs = resolve(root, rel);
        addRange(abs, { start: 1, end: Number.MAX_SAFE_INTEGER });
      }
    } catch {
      // Ignore untracked lookup errors
    }
  }

  // Optional path filter
  if (paths && paths.length > 0) {
    const targetPaths = paths.map((p) => resolve(root, p));
    for (const abs of [...rangesByAbsPath.keys()]) {
      const matches = targetPaths.some((t) => abs === t || abs.startsWith(t.endsWith('/') ? t : `${t}/`));
      if (!matches) rangesByAbsPath.delete(abs);
    }
  }

  return rangesByAbsPath;
}

/**
 * Scan git diff hunks and return only findings introduced on added/modified lines,
 * enriched with mechanical fix availability and dry-run fix diffs.
 */
export function scanDiff({
  root = process.cwd(),
  staged = false,
  ref = null,
  base = null,
  paths = [],
  rules = [],
  config = { detector: {} },
  isSuppressed = null,
} = {}) {
  const rangesByAbsPath = getDiffLineRanges(root, { staged, ref, base, paths });
  const files = [...rangesByAbsPath.keys()];

  const scanned = scanFiles({ root, files, rules, config, isSuppressed });
  let findings = scanned.findings.filter((f) => {
    const abs = resolve(root, f.file);
    const ranges = rangesByAbsPath.get(abs);
    if (!ranges || ranges.length === 0) return false;
    return ranges.some((r) => f.line >= r.start && f.line <= r.end);
  });

  if (config?.severityOverrides && Object.keys(config.severityOverrides).length > 0) {
    findings = applySeverityOverrides(findings, config.severityOverrides);
  }

  // Enrich with fix availability and dry-run suggested diff
  const fixDiffCache = new Map();
  for (const f of findings) {
    const hasFixer = Boolean(FIXERS[f.rule]);
    f.fixAvailable = hasFixer;
    if (hasFixer) {
      const key = `${f.file}::${f.rule}`;
      if (!fixDiffCache.has(key)) {
        try {
          const preview = applyFixes([resolve(root, f.file)], {
            root,
            dryRun: true,
            ruleFilter: f.rule,
            rules,
          });
          const diffEntry = preview.diffs?.[0]?.diff || null;
          fixDiffCache.set(key, diffEntry);
        } catch {
          fixDiffCache.set(key, null);
        }
      }
      const suggested = fixDiffCache.get(key);
      if (suggested) f.suggestedFixDiff = suggested;
    }
  }

  const changedFiles = files.map((abs) => relative(root, abs) || abs);

  return {
    ...scanned,
    findings,
    changedFiles,
    staged,
    ref: base ? `${base}...HEAD` : (ref || (staged ? '--staged' : 'HEAD')),
    meta: {
      filesScanned: files.length - scanned.skipped.length,
      changedFilesCount: changedFiles.length,
      rulesApplied: rules.length,
    },
  };
}

/**
 * Extract a single-line GitHub suggestion replacement from a unified diff when safe.
 */
function extractSuggestionBlock(diffText) {
  if (!diffText) return null;
  const lines = diffText.split('\n');
  const hunks = lines.filter((l) => l.startsWith('@@ '));
  if (hunks.length !== 1) return null;
  const removed = lines.filter((l) => l.startsWith('-') && !l.startsWith('--- '));
  const added = lines.filter((l) => l.startsWith('+') && !l.startsWith('+++ '));
  if (removed.length !== 1 || added.length !== 1) return null;
  return added[0].slice(1);
}

/**
 * Render diff findings as GitHub Pull Request inline review comments,
 * with embedded suggestion blocks for mechanically fixable rules.
 */
export function renderPrComments({ findings = [], vault = null } = {}) {
  const scrub = (s) => (vault ? vault.scrub(s) : s);
  return findings.map((f) => {
    const parts = [
      `**[airtight · ${(f.severity || 'medium').toUpperCase()}]** \`${f.rule}\`${f.cwe ? ` (${f.cwe})` : ''}`,
      '',
      scrub(f.message || f.title || 'Security finding detected.'),
    ];
    if (f.fix) {
      parts.push('', `**Fix:** ${scrub(f.fix)}`);
    }
    const suggestion = extractSuggestionBlock(f.suggestedFixDiff);
    if (suggestion !== null) {
      parts.push('', '```suggestion', scrub(suggestion), '```');
    }
    return {
      path: f.file,
      line: f.line,
      side: 'RIGHT',
      rule: f.rule,
      severity: f.severity,
      body: parts.join('\n'),
    };
  });
}
