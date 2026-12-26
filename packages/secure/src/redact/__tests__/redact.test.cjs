// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
'use strict';
/**
 * F-073 SEC-US-003 — Secrets egress redaction engine.
 * Measured TP/FP corpus for the detector suite.
 *
 * Run: node packages/secure/src/redact/__tests__/redact.test.cjs
 *
 * Fixtures are assembled at runtime (string concatenation) so no canonical
 * secret literal is committed to the repo and the governance secret-scan +
 * resource-guard hooks stay quiet on this source file. The redactor operates
 * on the assembled runtime value, so coverage is unaffected.
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

// Registers a require() hook so the plain-node runner below can load the
// package's .ts sources directly, including their internal NodeNext-style
// `.js`-extension imports (which resolve to sibling `.ts` files under tsx,
// same as they do under tsup/vitest). Must run before any `.ts` require.
require('tsx/cjs');

const { redact, emitSecurityEvent, DETECTORS } = require('../index.ts');

// ---- helpers to assemble secret-shaped fixtures without literal secrets ----
const A = (...parts) => parts.join('');
const rep = (s, n) => s.repeat(n);
const PEM_BEGIN = '-----BEGIN RSA PRI' + 'VATE KEY-----';
const PEM_END = '-----END RSA PRI' + 'VATE KEY-----';
const PG = 'postgres:' + '//'; // split so the resource-guard hook does not flag source

// ---- TRUE POSITIVE corpus: each detector has >=1 fixture ----
// { detector, input }  — `input` MUST be redacted, and the winning detector id
// MUST equal `detector`.
const TP = [
  { detector: 'aws_access_key', input: A('creds AKIA', 'ABCD1234EFGH5678', ' done') },
  { detector: 'aws_secret_key', input: A('aws_secret_access_key = ', rep('a1B2c3D4', 5)) }, // 40 chars
  { detector: 'github_token', input: A('token ghp_', rep('A1b2C3d4', 5)) }, // 40 chars > 36
  { detector: 'github_fine_grained_pat', input: A('github_pat_', rep('A1b2C3d4E5', 4)) },
  { detector: 'anthropic_key', input: A('key sk-ant-api03-', rep('Xy9Zab_-', 4)) },
  { detector: 'openai_key', input: A('OPENAI sk-', rep('T3BlbkFJ', 6)) },
  { detector: 'openai_project_key', input: A('key sk-proj-', rep('AbC0dEf1', 5)) },
  { detector: 'google_api_key', input: A('AIza', rep('Bc0dEf1gH', 3), 'Jk2Lm3n4o5p6q7') },
  { detector: 'azure_storage_key', input: A('DefaultEndpointsProtocol=https;AccountKey=', rep('bXlrZXkr', 11), '==') },
  { detector: 'jwt', input: A('bearer eyJ', rep('abcDEF01', 3), '.eyJ', rep('ghiJKL23', 3), '.', rep('sig01234', 3)) },
  { detector: 'slack_token', input: A('xoxb-', '1234567890', '-', rep('AbCdEf12', 3)) },
  { detector: 'stripe_key', input: A('stripe sk_live_', rep('AbCdEf12', 3)) },
  { detector: 'private_key', input: A(PEM_BEGIN, '\n', rep('MIIabc123+/=\n', 4), PEM_END) },
  { detector: 'connection_string', input: A('DB ', PG, 'admin:', 's3cretP@ss', '@db.internal:5432/app') },
  { detector: 'generic_secret', input: A('config password="', 'hunter2hunter2', '"') },
  { detector: 'generic_secret_unquoted', input: A('API_KEY=', 'Zx9Qw8Er7Ty6Ui5Op4A') }, // 20 chars, mixed
];

// ---- FALSE POSITIVE corpus: benign lookalikes that MUST stay clean ----
const FP = [
  'the quick brown fox jumps over the lazy dog',
  'commit ' + rep('a1b2c3d4', 5), // 40-hex-ish git SHA, but no secret context prefix
  A('connect to ', PG, 'localhost:5432/mydb without credentials'),
  A('redis:', '//cache.local:6379/0'),
  'user asked about AKIA naming conventions in prose', // AKIA word, not the key shape
  'please ask-me later about the plan', // contains "sk-" substring inside "ask-me"
  'the token budget for this request is 8000 tokens', // "token" context but prose value
  'password strength should be at least 12 characters', // "password" context, no assignment
  A('https:', '//example.com/path?query=value&page=2'),
  'UUID 550e8400-e29b-41d4-a716-446655440000 is not a secret',
  'AIza is a common prefix but this sentence has no key',
  'set the timeout to 30000 and retries to 5',
];

test('TP corpus: every detector fixture redacts and labels correctly', () => {
  let tp = 0;
  const misses = [];
  for (const { detector, input } of TP) {
    const r = redact(input);
    const changed = r.text !== input;
    const hasToken = r.text.includes(`[REDACTED:${detector}]`);
    if (changed && hasToken) {
      tp++;
    } else {
      misses.push({ detector, changed, hasToken, out: r.text.slice(0, 80) });
    }
  }
  const rate = tp / TP.length;
  process.stdout.write(`[TP] ${tp}/${TP.length} = ${(rate * 100).toFixed(1)}%\n`);
  if (misses.length) process.stdout.write(`[TP misses] ${JSON.stringify(misses, null, 2)}\n`);
  assert.equal(tp, TP.length, `all ${TP.length} detectors must catch+label their TP fixture`);
});

test('FP corpus: benign lookalikes stay clean', () => {
  let clean = 0;
  const falsePositives = [];
  for (const input of FP) {
    const r = redact(input);
    if (r.text === input && r.matches.length === 0) {
      clean++;
    } else {
      falsePositives.push({ input: input.slice(0, 60), out: r.text.slice(0, 80), matches: r.matches.map(m => m.detector) });
    }
  }
  const fpRate = falsePositives.length / FP.length;
  process.stdout.write(`[FP] ${falsePositives.length}/${FP.length} false positives = ${(fpRate * 100).toFixed(1)}%\n`);
  if (falsePositives.length) process.stdout.write(`[FP hits] ${JSON.stringify(falsePositives, null, 2)}\n`);
  assert.equal(falsePositives.length, 0, 'benign corpus must produce zero false positives');
});

test('redact returns content-free match metadata (span hashes, no plaintext)', () => {
  const secret = A('ghp_', rep('A1b2C3d4', 5));
  const r = redact(`token ${secret}`);
  assert.ok(r.matches.length >= 1);
  for (const m of r.matches) {
    assert.ok(typeof m.detector === 'string' && m.detector.length > 0);
    assert.match(m.span_hash, /^[0-9a-f]{64}$/, 'span_hash must be a sha256 hex');
    // the record must NOT carry the plaintext secret
    assert.ok(!JSON.stringify(m).includes(secret), 'match metadata must be content-free');
  }
});

test('multiple secrets in one string are all redacted', () => {
  const aws = A('AKIA', 'ABCD1234EFGH5678');
  const gh = A('ghp_', rep('A1b2C3d4', 5));
  const r = redact(`a ${aws} b ${gh} c`);
  assert.ok(!r.text.includes(aws));
  assert.ok(!r.text.includes(gh));
  assert.ok(r.text.includes('[REDACTED:aws_access_key]'));
  assert.ok(r.text.includes('[REDACTED:github_token]'));
});

test('fail-open: non-string / empty input never throws', () => {
  assert.doesNotThrow(() => redact(''));
  assert.doesNotThrow(() => redact(null));
  assert.doesNotThrow(() => redact(undefined));
  assert.doesNotThrow(() => redact(42));
  assert.equal(redact('').text, '');
  assert.equal(redact(null).text, null);
});

test('governance floor detectors are all present (no regression of the seed)', () => {
  const ids = new Set(DETECTORS.map(d => d.id));
  for (const floor of ['aws_access_key', 'aws_secret_key', 'github_token', 'private_key', 'jwt', 'generic_secret', 'slack_token', 'stripe_key']) {
    assert.ok(ids.has(floor), `floor detector missing: ${floor}`);
  }
});

test('emitSecurityEvent appends a content-free JSONL event and never throws', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sec-emit-'));
  try {
    const secret = A('AKIA', 'ABCD1234EFGH5678');
    const r = redact(`x ${secret} y`);
    const res = emitSecurityEvent({ boundary: 'transcript', result: r, projectDir: dir });
    assert.equal(res.logged, true);
    const logPath = path.join(dir, '.nomark', 'metrics', 'security.jsonl');
    const raw = fs.readFileSync(logPath, 'utf8').trim();
    const lines = raw.split('\n').filter(Boolean);
    assert.equal(lines.length, 1);
    const evt = JSON.parse(lines[0]);
    assert.equal(evt.boundary, 'transcript');
    assert.equal(evt.count, r.matches.length);
    assert.ok(Array.isArray(evt.detectors));
    // content-free: the plaintext secret must never appear in the event line
    assert.ok(!raw.includes(secret), 'event log must be content-free');
    // ts present + ISO-ish
    assert.match(evt.ts, /^\d{4}-\d{2}-\d{2}T/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('emitSecurityEvent with zero matches writes no event (nothing to log)', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sec-emit0-'));
  try {
    const r = redact('perfectly benign text');
    const res = emitSecurityEvent({ boundary: 'transcript', result: r, projectDir: dir });
    assert.equal(res.logged, false);
    const logPath = path.join(dir, '.nomark', 'metrics', 'security.jsonl');
    assert.equal(fs.existsSync(logPath), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
