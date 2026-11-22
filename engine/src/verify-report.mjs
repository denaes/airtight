// Deterministic post-synthesis citation verifier for review reports.
//
// Catches hallucinated file paths and out-of-range line numbers before a
// security review report is delivered to a user.

import { existsSync, readFileSync, statSync } from 'node:fs';
import { relative, resolve } from 'node:path';

const CITATION_REGEX = /(?:^|[\s(`[,])((?:[A-Za-z0-9_.\-/]*\/[A-Za-z0-9_.\-]+|[A-Za-z0-9_.\-]+\.[A-Za-z0-9]{1,12})):(\d+)(?:-(\d+))?(?=[\s)`\],.;:]|$)/g;

const IGNORED_PREFIXES = ['http:', 'https:', 'file:', 'mailto:', 'urn:', 'cwe-', 'owasp:'];

/**
 * Extract and verify all file:line and file:start-end citations in a markdown/text report.
 */
export function verifyReportCitations(reportText, { root = process.cwd() } = {}) {
  const absRoot = resolve(root);
  const lineCountCache = new Map();
  const seen = new Set();
  const valid = [];
  const invalid = [];

  for (const match of String(reportText || '').matchAll(CITATION_REGEX)) {
    const file = match[1];
    const start = Number.parseInt(match[2], 10);
    const end = match[3] ? Number.parseInt(match[3], 10) : start;
    const raw = `${file}:${match[2]}${match[3] ? `-${match[3]}` : ''}`;

    const lower = file.toLowerCase();
    if (IGNORED_PREFIXES.some((p) => lower.startsWith(p))) continue;
    if (seen.has(raw)) continue;
    seen.add(raw);

    const absPath = resolve(absRoot, file);
    const relFromRoot = relative(absRoot, absPath);
    if (relFromRoot.startsWith('..') || relFromRoot === '') {
      invalid.push({ citation: raw, file, start, end, reason: 'path escapes repository root' });
      continue;
    }

    if (!existsSync(absPath)) {
      invalid.push({ citation: raw, file, start, end, reason: 'file does not exist' });
      continue;
    }

    let isFile = false;
    try {
      isFile = statSync(absPath).isFile();
    } catch {
      isFile = false;
    }
    if (!isFile) {
      invalid.push({ citation: raw, file, start, end, reason: 'target is not a regular file' });
      continue;
    }

    let lineCount = lineCountCache.get(absPath);
    if (lineCount === undefined) {
      const content = readFileSync(absPath, 'utf8');
      lineCount = content === '' ? 0 : content.split('\n').length;
      lineCountCache.set(absPath, lineCount);
    }

    if (start < 1 || end < start || end > lineCount) {
      invalid.push({
        citation: raw,
        file,
        start,
        end,
        lineCount,
        reason: `line range ${start}-${end} out of bounds (file has ${lineCount} lines)`,
      });
      continue;
    }

    valid.push({ citation: raw, file, start, end, lineCount });
  }

  return {
    totalCitations: valid.length + invalid.length,
    validCount: valid.length,
    invalidCount: invalid.length,
    valid,
    invalid,
  };
}
