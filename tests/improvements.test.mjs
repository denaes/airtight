import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { verifyReportCitations } from '../engine/src/verify-report.mjs';
import { scanDiff, renderPrComments } from '../engine/src/diff.mjs';
import { applyFixes } from '../engine/src/fix.mjs';
import * as store from '../engine/src/store.mjs';
import { run } from '../engine/src/cli.mjs';
import { compileAll } from '../engine/src/rules.mjs';
import { ROOT } from './helpers.mjs';

const RULES = compileAll(JSON.parse(readFileSync(join(ROOT, 'engine', 'build', 'rules.json'), 'utf8')));

test('verifyReportCitations validates real file:line citations and catches hallucinated paths/lines', () => {
  const dir = mkdtempSync(join(tmpdir(), 'airtight-verify-report-'));
  try {
    mkdirSync(join(dir, 'src'), { recursive: true });
    writeFileSync(join(dir, 'src/auth.js'), 'line 1\nline 2\nline 3\n');

    const report = [
      '## Findings',
      '- Valid single line: src/auth.js:2',
      '- Valid range: `src/auth.js:1-3`',
      '- Ignore URLs: https://example.com:8443/path and CWE-89',
      '- Hallucinated file: src/nonexistent.js:10',
      '- Out of bounds line: src/auth.js:99',
      '- Traversal attempt: ../etc/passwd:1',
    ].join('\n');

    const res = verifyReportCitations(report, { root: dir });
    assert.equal(res.validCount, 2);
    assert.equal(res.invalidCount, 3);
    assert.deepEqual(res.valid.map((v) => v.citation), ['src/auth.js:2', 'src/auth.js:1-3']);
    assert.ok(res.invalid.some((i) => i.citation === 'src/nonexistent.js:10' && i.reason.includes('does not exist')));
    assert.ok(res.invalid.some((i) => i.citation === 'src/auth.js:99' && i.reason.includes('out of bounds')));
    assert.ok(res.invalid.some((i) => i.citation === '../etc/passwd:1' && i.reason.includes('escapes')));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('cli verify-report exits 0 on valid report and 2 on invalid citations', () => {
  const dir = mkdtempSync(join(tmpdir(), 'airtight-verify-cli-'));
  try {
    writeFileSync(join(dir, 'app.js'), 'const a = 1;\nconst b = 2;\n');
    writeFileSync(join(dir, 'ok.md'), 'See app.js:2 for details.\n');
    writeFileSync(join(dir, 'bad.md'), 'See app.js:42 and ghost.js:1.\n');

    const prev = process.cwd();
    process.chdir(dir);
    try {
      let out = '';
      const codeOk = run(['verify-report', 'ok.md'], { out: (s) => { out += s; }, err: () => {} });
      assert.equal(codeOk, 0);
      assert.match(out, /1\/1 citation\(s\) verified/);

      let errOut = '';
      const codeBad = run(['verify-report', 'bad.md'], { out: () => {}, err: (s) => { errOut += s; } });
      assert.equal(codeBad, 2);
      assert.match(errOut, /2 invalid citation\(s\)/);
    } finally {
      process.chdir(prev);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('scanDiff --base <branch> computes three-dot PR diff and renderPrComments embeds GitHub suggestion blocks', () => {
  const dir = mkdtempSync(join(tmpdir(), 'airtight-pr-diff-'));
  try {
    execFileSync('git', ['init'], { cwd: dir, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.name', 'Test'], { cwd: dir, stdio: 'ignore' });

    writeFileSync(join(dir, 'client.js'), 'const ok = true;\n');
    execFileSync('git', ['add', 'client.js'], { cwd: dir, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'base'], { cwd: dir, stdio: 'ignore' });
    const baseSha = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir, encoding: 'utf8' }).trim();

    execFileSync('git', ['checkout', '-b', 'feat/insecure'], { cwd: dir, stdio: 'ignore' });
    writeFileSync(join(dir, 'client.js'), 'const ok = true;\nconst agent = new https.Agent({ rejectUnauthorized: false });\n');
    execFileSync('git', ['add', 'client.js'], { cwd: dir, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'add insecure agent'], { cwd: dir, stdio: 'ignore' });

    const res = scanDiff({ root: dir, base: baseSha, rules: RULES });
    assert.equal(res.ref, `${baseSha}...HEAD`);
    assert.ok(res.findings.some((f) => f.rule === 'js/tls-verification-disabled' && f.line === 2));

    const comments = renderPrComments({ findings: res.findings, vault: res.vault });
    assert.equal(comments.length, 1);
    assert.equal(comments[0].path, 'client.js');
    assert.equal(comments[0].line, 2);
    assert.equal(comments[0].side, 'RIGHT');
    assert.match(comments[0].body, /```suggestion/);
    assert.match(comments[0].body, /rejectUnauthorized: true/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('applyFixes --verify-tests rolls back patches when tests fail and keeps them when tests pass', () => {
  const dir = mkdtempSync(join(tmpdir(), 'airtight-fix-verify-'));
  try {
    const file = join(dir, 'net.js');
    const original = 'const agent = new https.Agent({ rejectUnauthorized: false });\n';
    writeFileSync(file, original);

    // 1. Failing test command triggers full rollback
    const failRes = applyFixes([dir], {
      root: dir,
      rules: RULES,
      verifyTestsCmd: 'node -e "process.exit(1)"',
    });
    assert.equal(failRes.rolledBack, true);
    assert.equal(failRes.testVerification.passed, false);
    assert.equal(failRes.fixedCount, 0);
    assert.equal(readFileSync(file, 'utf8'), original);

    // 2. Passing test command keeps the fix
    const passRes = applyFixes([dir], {
      root: dir,
      rules: RULES,
      verifyTestsCmd: 'node -e "process.exit(0)"',
    });
    assert.equal(passRes.rolledBack, false);
    assert.equal(passRes.testVerification.passed, true);
    assert.equal(passRes.fixedCount, 1);
    assert.match(readFileSync(file, 'utf8'), /rejectUnauthorized: true/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('store.exportFindings supports csv, github-issues, linear, and jira formats', () => {
  const records = new Map([
    ['id-1', {
      id: 'id-1',
      rule: 'js/tls-verification-disabled',
      title: 'TLS verification disabled',
      domain: 'appsec',
      severity: 'high',
      confidence: 'confirmed',
      cwe: 'CWE-295',
      location: 'src/client.js:12',
      status: 'open',
      due: '2026-12-01T00:00:00.000Z',
    }],
    ['id-2', {
      id: 'id-2',
      rule: 'py/flask-debug-enabled',
      title: 'Flask debug mode',
      domain: 'appsec',
      severity: 'medium',
      confidence: 'firm',
      cwe: 'CWE-489',
      location: 'app.py:4',
      status: 'fixed',
      due: '2026-12-10T00:00:00.000Z',
    }],
  ]);

  const csv = store.exportFindings(records, { format: 'csv', status: 'active' });
  assert.match(csv, /id,status,severity/);
  assert.match(csv, /id-1,open,high/);
  assert.doesNotMatch(csv, /id-2/);

  const gh = JSON.parse(store.exportFindings(records, { format: 'github-issues', status: 'active' }));
  assert.equal(gh.length, 1);
  assert.match(gh[0].title, /\[HIGH\] js\/tls-verification-disabled/);
  assert.ok(gh[0].labels.includes('severity:high'));

  const linear = JSON.parse(store.exportFindings(records, { format: 'linear', status: 'active' }));
  assert.equal(linear.length, 1);
  assert.equal(linear[0].priority, 2);

  const jira = JSON.parse(store.exportFindings(records, { format: 'jira', status: 'all' }));
  assert.equal(jira.length, 2);
  assert.equal(jira[0].fields.issuetype.name, 'Bug');
});
