// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
'use strict';
/**
 * F-073 SEC-US-003 — boundary-wiring integration test.
 *
 * Proves the three egress writers scrub secrets through @nomark-ai/secure:
 *   - session-transcript.cjs#appendLine       (transcript boundary)
 *   - thinking-capture.cjs#projectAndAppend    (thinking boundary)
 *   - relay-brief-writer.cjs                    (relay boundary, driven as a CLI)
 * For each: a seeded secret is redacted, a content-free event is appended to
 * .nomark/metrics/security.jsonl, and the write still succeeds (fail-open).
 *
 * Run: node packages/secure/src/redact/__tests__/boundary.test.cjs
 *
 * Secrets are assembled at runtime so no canonical secret literal is committed.
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

// ST/TC below in-process require() the secure package's `.ts` sources
// (fail-open, wrapped in try/catch). Registering the tsx require hook here
// (process-wide, before those requires happen) lets that resolve, same as
// the direct `.ts` require in redact.test.cjs.
require('tsx/cjs');

const A = (...p) => p.join('');
const rep = (s, n) => s.repeat(n);
const AWS = A('AKIA', 'ABCD1234EFGH5678');
const GH = A('ghp_', rep('A1b2C3d4', 5));

// packages/secure/src/redact/__tests__ -> packages/method/nomark_v2/code/scripts
const SCRIPTS = path.resolve(__dirname, '..', '..', '..', '..', 'method', 'nomark_v2', 'code', 'scripts');
const ST = path.join(SCRIPTS, 'session-transcript.cjs');
const TC = path.join(SCRIPTS, 'thinking-capture.cjs');
const RELAY = path.join(SCRIPTS, 'relay-brief-writer.cjs');

// relay-brief-writer.cjs runs as a spawned child process (below), so the
// require('tsx/cjs') registered above (this process) does not reach it. Give
// the child the same hook via NODE_OPTIONS so its in-process `.ts` require
// of the secure package resolves identically to the in-process ST/TC calls.
const TSX_HOOK = require.resolve('tsx/cjs');

function tmpProject() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sec-boundary-'));
  fs.mkdirSync(path.join(dir, '.nomark', 'sessions'), { recursive: true });
  return dir;
}
function readSecurityLog(dir) {
  const p = path.join(dir, '.nomark', 'metrics', 'security.jsonl');
  if (!fs.existsSync(p)) return { path: p, raw: '', events: [] };
  const raw = fs.readFileSync(p, 'utf8');
  const events = raw.split('\n').filter(Boolean).map((l) => JSON.parse(l));
  return { path: p, raw, events };
}

test('transcript boundary: appendLine redacts + logs event + write succeeds', () => {
  const dir = tmpProject();
  try {
    process.env.CLAUDE_PROJECT_DIR = dir;
    delete require.cache[require.resolve(ST)];
    const st = require(ST);
    const file = path.join(dir, '.nomark', 'sessions', '2026-07-19-boundary.jsonl');
    const ok = st.appendLine(file, {
      ts: '2026-07-19T00:00:00Z',
      role: 'agent',
      content: `deploying with ${AWS} now`,
    });
    assert.equal(ok, true, 'write must succeed (fail-open)');
    const written = fs.readFileSync(file, 'utf8');
    assert.ok(!written.includes(AWS), 'secret must not persist');
    assert.ok(written.includes('[REDACTED:aws_access_key]'), 'redaction token present');
    const { raw, events } = readSecurityLog(dir);
    assert.ok(events.length >= 1, 'security event logged');
    assert.equal(events[0].boundary, 'transcript');
    assert.ok(!raw.includes(AWS), 'security log is content-free');
  } finally {
    delete require.cache[require.resolve(ST)];
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('thinking boundary: projectAndAppend redacts + logs event + write succeeds', () => {
  const dir = tmpProject();
  try {
    const tc = require(TC);
    const upstream = path.join(dir, 'upstream.jsonl');
    fs.writeFileSync(upstream, JSON.stringify({
      type: 'assistant',
      uuid: 'u1',
      timestamp: '2026-07-19T00:00:00Z',
      message: { model: 'claude-opus-4-8', content: [{ type: 'thinking', thinking: `the key is ${GH} keep it safe` }] },
    }) + '\n');
    const nomark = path.join(dir, '.nomark', 'sessions', 'think.jsonl');
    const stats = tc.projectAndAppend(upstream, nomark, { canaryStamp: false, projectDir: dir });
    assert.equal(stats.appended, 1, 'record written (fail-open)');
    const written = fs.readFileSync(nomark, 'utf8');
    assert.ok(!written.includes(GH), 'secret must not persist');
    assert.ok(written.includes('[REDACTED:github_token]'), 'redaction token present');
    const { raw, events } = readSecurityLog(dir);
    assert.ok(events.some((e) => e.boundary === 'thinking'), 'thinking event logged');
    assert.ok(!raw.includes(GH), 'security log is content-free');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('relay boundary: brief write redacts secret from progress-derived state', () => {
  const dir = tmpProject();
  try {
    // A TODO story whose title carries a seeded secret — flows into the brief.
    const progress = `# Progress\n\n### US-901: ship ${AWS} creds\n- **Status:** TODO\n- **Files:** \`a.txt\`\n`;
    fs.writeFileSync(path.join(dir, 'progress.md'), progress);
    const res = spawnSync(process.execPath, [
      RELAY, '--feature', 'boundary', '--prd', 'tasks/none.json', '--depth', '1',
    ], {
      cwd: dir,
      env: {
        ...process.env,
        CLAUDE_PROJECT_DIR: dir,
        NODE_OPTIONS: `${process.env.NODE_OPTIONS || ''} --require=${TSX_HOOK}`.trim(),
      },
      encoding: 'utf8',
    });
    const briefsDir = path.join(dir, '.nomark', 'briefs');
    const files = fs.existsSync(briefsDir) ? fs.readdirSync(briefsDir) : [];
    assert.ok(files.length >= 1, `brief must be written (stderr: ${res.stderr})`);
    const briefRaw = fs.readFileSync(path.join(briefsDir, files[0]), 'utf8');
    assert.ok(!briefRaw.includes(AWS), 'secret must not persist in brief');
    assert.ok(briefRaw.includes('[REDACTED:aws_access_key]'), 'redaction token present in brief');
    const { raw, events } = readSecurityLog(dir);
    assert.ok(events.some((e) => e.boundary === 'relay'), 'relay event logged');
    assert.ok(!raw.includes(AWS), 'security log is content-free');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('benign write emits no event (clean path), and the write still succeeds', () => {
  const dir = tmpProject();
  try {
    process.env.CLAUDE_PROJECT_DIR = dir;
    delete require.cache[require.resolve(ST)];
    const st = require(ST);
    const file = path.join(dir, '.nomark', 'sessions', 'clean.jsonl');
    const ok = st.appendLine(file, { ts: '2026-07-19T00:00:00Z', role: 'agent', content: 'nothing secret here' });
    assert.equal(ok, true);
    assert.ok(fs.readFileSync(file, 'utf8').includes('nothing secret here'));
    assert.equal(fs.existsSync(path.join(dir, '.nomark', 'metrics', 'security.jsonl')), false, 'no event for clean write');
  } finally {
    delete require.cache[require.resolve(ST)];
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
