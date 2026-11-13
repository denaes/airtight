import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { readFileSync } from 'node:fs';
import { buildSecurityGuide, detectProjectStack, renderGuideText, renderGuideCompact } from '../engine/src/guide.mjs';
import { compileAll } from '../engine/src/rules.mjs';
import { run } from '../engine/src/cli.mjs';
import { ROOT } from './helpers.mjs';

const RULES = compileAll(JSON.parse(readFileSync(join(ROOT, 'engine', 'build', 'rules.json'), 'utf8')));

test('buildSecurityGuide matches security domains from natural language task queries', () => {
  const guide = buildSecurityGuide({
    query: 'upload zip archive and query postgres sql',
    stack: 'express',
    rules: RULES,
  });

  const topicIds = guide.matchedTopics.map((t) => t.id);
  assert.ok(topicIds.includes('upload'), 'should match upload/archive topic');
  assert.ok(topicIds.includes('sql'), 'should match sql topic');
  assert.ok(guide.frameworks.some((f) => f.id === 'express'), 'should include express framework guide');
  assert.ok(guide.enforcedRules.length > 0, 'should attach enforced Airtight rules');
});

test('detectProjectStack auto-detects Next.js, Express, and FastAPI from workspace manifests', () => {
  const dir = mkdtempSync(join(tmpdir(), 'airtight-guide-test-'));
  try {
    writeFileSync(
      join(dir, 'package.json'),
      JSON.stringify({
        dependencies: { next: '14.2.0', express: '4.19.2' },
      })
    );
    writeFileSync(join(dir, 'requirements.txt'), 'fastapi==0.110.0\nuvicorn\n');

    const stacks = detectProjectStack(dir);
    assert.ok(stacks.includes('nextjs'));
    assert.ok(stacks.includes('express'));
    assert.ok(stacks.includes('fastapi'));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI airtight guide supports text, --compact, and --json modes', () => {
  const outText = [];
  const code1 = run(['guide', 'jwt', 'oauth', '--stack', 'nextjs'], { out: (s) => outText.push(s), err: () => {} });
  assert.strictEqual(code1, 0);
  assert.match(outText.join('\n'), /Authentication, JWTs & Session Management/);
  assert.match(outText.join('\n'), /OAuth 2\.0, OIDC & Redirect Flows/);
  assert.match(outText.join('\n'), /Next\.js/);

  const outCompact = [];
  const code2 = run(['guide', 'ssrf', '--compact'], { out: (s) => outCompact.push(s), err: () => {} });
  assert.strictEqual(code2, 0);
  const compactStr = outCompact.join('\n');
  assert.match(compactStr, /^GUIDE query="ssrf" topics=\[ssrf\]/);
  assert.match(compactStr, /\[INVARIANT:ssrf\]/);
  assert.match(compactStr, /\[FORBIDDEN:ssrf\]/);
  assert.match(compactStr, /\[SECURE:ssrf\]/);

  const outJson = [];
  const code3 = run(['guide', 'stripe', 'payment', '--json'], { out: (s) => outJson.push(s), err: () => {} });
  assert.strictEqual(code3, 0);
  const parsed = JSON.parse(outJson.join('\n'));
  assert.ok(parsed.matchedTopics.some((t) => t.id === 'state'));
});
