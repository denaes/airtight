import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { parseUnifiedZeroDiff, scanDiff } from '../engine/src/diff.mjs';
import { compileAll } from '../engine/src/rules.mjs';
import { run } from '../engine/src/cli.mjs';
import { handleToolCall } from '../engine/src/mcp.mjs';
import { readFileSync } from 'node:fs';
import { ROOT } from './helpers.mjs';

const RULES = compileAll(JSON.parse(readFileSync(join(ROOT, 'engine', 'build', 'rules.json'), 'utf8')));

function initGitRepo() {
  const dir = mkdtempSync(join(tmpdir(), 'airtight-diff-test-'));
  execFileSync('git', ['init'], { cwd: dir, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.name', 'Test User'], { cwd: dir, stdio: 'ignore' });
  return dir;
}

test('parseUnifiedZeroDiff extracts added and modified line ranges and ignores pure deletions', () => {
  const sampleDiff = [
    'diff --git a/src/app.js b/src/app.js',
    'index 1111111..2222222 100644',
    '--- a/src/app.js',
    '+++ b/src/app.js',
    '@@ -10,0 +11,3 @@',
    '+const a = 1;',
    '+const b = 2;',
    '+const c = 3;',
    '@@ -25,2 +28,0 @@',
    '-const removed1 = true;',
    '-const removed2 = true;',
    '@@ -40 +41 @@',
    '-const oldLine = 1;',
    '+const newLine = 2;',
  ].join('\n');

  const map = parseUnifiedZeroDiff(sampleDiff);
  assert.ok(map.has('src/app.js'));
  const ranges = map.get('src/app.js');
  assert.deepStrictEqual(ranges, [
    { start: 11, end: 13 },
    { start: 41, end: 41 },
  ]);
});

test('scanDiff ignores pre-existing legacy findings on untouched lines and flags findings on modified lines with fix preview', () => {
  const dir = initGitRepo();
  try {
    // Commit a file with a pre-existing finding on line 2
    const file = join(dir, 'server.js');
    writeFileSync(
      file,
      [
        '// Legacy file',
        'const legacy = eval(userCode);',
        '',
        'function connect() {',
        '  return true;',
        '}',
      ].join('\n')
    );
    execFileSync('git', ['add', 'server.js'], { cwd: dir, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'Initial legacy commit'], { cwd: dir, stdio: 'ignore' });

    // Now modify line 5 to introduce a TLS verification vulnerability (which also has a mechanical fixer)
    writeFileSync(
      file,
      [
        '// Legacy file',
        'const legacy = eval(userCode);',
        '',
        'function connect() {',
        '  const agent = new https.Agent({ rejectUnauthorized: false });',
        '  return agent;',
        '}',
      ].join('\n')
    );

    const res = scanDiff({ root: dir, rules: RULES });
    // Should NOT contain the line 2 eval finding!
    assert.strictEqual(res.findings.some((f) => f.line === 2), false, 'pre-existing untouched line finding must be filtered out');
    // MUST contain the line 5 TLS finding!
    const tlsFinding = res.findings.find((f) => f.line === 5);
    assert.ok(tlsFinding, 'newly introduced finding on modified hunk must be flagged');
    assert.strictEqual(tlsFinding.fixAvailable, true);
    assert.ok(tlsFinding.suggestedFixDiff && tlsFinding.suggestedFixDiff.includes('rejectUnauthorized: true'));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('scanDiff --staged scans only staged hunks and ignores unstaged working tree edits', async () => {
  const dir = initGitRepo();
  try {
    const file = join(dir, 'app.py');
    writeFileSync(
      file,
      [
        'import requests',
        'def fetch_data():',
        '    return requests.get("https://example.com", timeout=5)',
      ].join('\n')
    );
    execFileSync('git', ['add', 'app.py'], { cwd: dir, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'Initial'], { cwd: dir, stdio: 'ignore' });

    // Stage a clean change on line 3
    writeFileSync(
      file,
      [
        'import requests',
        'def fetch_data():',
        '    return requests.get("https://api.example.com", timeout=10)',
      ].join('\n')
    );
    execFileSync('git', ['add', 'app.py'], { cwd: dir, stdio: 'ignore' });

    // Make an unstaged bad change in working tree on line 4
    writeFileSync(
      file,
      [
        'import requests',
        'def fetch_data():',
        '    return requests.get("https://api.example.com", timeout=10)',
        '    requests.get("https://insecure.example.com", verify=False)',
      ].join('\n')
    );

    const stagedRes = scanDiff({ root: dir, staged: true, rules: RULES });
    assert.strictEqual(stagedRes.findings.length, 0, 'staged diff should be clean');

    const workingRes = scanDiff({ root: dir, staged: false, rules: RULES });
    assert.ok(workingRes.findings.some((f) => f.rule === 'py/requests-verify-false'), 'working tree diff should catch verify=False');

    // Also verify MCP airtight_check_diff tool
    const mcpRes = await handleToolCall('airtight_check_diff', { staged: false, format: 'compact' }, { root: dir });
    assert.match(mcpRes.content[0].text, /FAIL 1 finding/);
    assert.match(mcpRes.content[0].text, /py\/requests-verify-false/);
    assert.match(mcpRes.content[0].text, /\[FIXABLE\]/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI airtight detect --compact and airtight diff --compact output single-line agent format', () => {
  const dir = initGitRepo();
  const prevCwd = process.cwd();
  try {
    process.chdir(dir);
    writeFileSync(
      join(dir, 'app.py'),
      [
        'import requests',
        'requests.get("https://example.com", verify=False, timeout=5)',
      ].join('\n')
    );

    const out = [];
    const code = run(['diff', '--compact'], { out: (s) => out.push(s), err: () => {} });
    assert.strictEqual(code, 2);
    const text = out.join('\n');
    const lines = text.trim().split('\n');
    assert.strictEqual(lines.length, 2, 'compact output for 1 finding should be exactly 2 lines (header + finding)');
    assert.match(lines[0], /^FAIL 1 finding\(s\)/);
    assert.match(lines[1], /^\[P[0-3]\/[A-Z]+\] app\.py:2 py\/requests-verify-false \(CWE-295\) \[FIXABLE\] —/);
  } finally {
    process.chdir(prevCwd);
    rmSync(dir, { recursive: true, force: true });
  }
});
