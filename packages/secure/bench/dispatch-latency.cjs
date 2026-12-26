#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
'use strict';

/**
 * dispatch-latency.cjs — measures end-to-end PreToolUse hook-dispatch latency
 * with @nomark-ai/secure's secure-dispatch.cjs wired into the chain (F-073
 * SEC-US-006). Asserts p95 < 300ms for the offline path (no LLM judge — the
 * PreToolUse policy engine never invokes the classifier's judge; NOMARK_MCP_GUARD_JUDGE
 * is forced off here anyway so the measurement is judge-free by construction).
 *
 * Spawns the real dispatcher (`node hook-dispatch.cjs PreToolUse`) against the
 * full registered PreToolUse chain, exactly as Claude Code invokes it — this is
 * end-to-end latency, not a single hook's require cost (see
 * scripts/bench-hooks.cjs for the per-hook breakdown this complements).
 *
 * Usage:
 *   node packages/secure/bench/dispatch-latency.cjs [--iterations N] [--json]
 */

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

function parseArgs(argv) {
  const out = { iterations: 30, warmup: 3, json: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') out.json = true;
    else if (a === '--iterations') out.iterations = parseInt(argv[++i], 10);
    else if (a === '--warmup') out.warmup = parseInt(argv[++i], 10);
  }
  return out;
}

function median(xs) {
  if (!xs.length) return 0;
  const s = [...xs].sort((a, b) => a - b);
  const mid = Math.floor(s.length / 2);
  return s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2;
}

function percentile(xs, p) {
  if (!xs.length) return 0;
  const s = [...xs].sort((a, b) => a - b);
  const idx = Math.min(s.length - 1, Math.ceil((p / 100) * s.length) - 1);
  return s[Math.max(0, idx)];
}

function round(ms) {
  return Math.round(ms * 100) / 100;
}

function findRepoRoot(start) {
  let dir = start;
  for (let i = 0; i < 10; i++) {
    if (fs.existsSync(path.join(dir, 'pnpm-workspace.yaml'))) return dir;
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  throw new Error('could not locate repo root (pnpm-workspace.yaml) from ' + start);
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const repoRoot = findRepoRoot(process.env.CLAUDE_PROJECT_DIR || process.cwd());
  const hooksDir = path.join(repoRoot, 'packages', 'method', 'nomark_v2', 'code', '.claude', 'hooks');
  const dispatcher = path.join(hooksDir, 'hook-dispatch.cjs');
  const registry = path.join(hooksDir, 'dispatch-registry.json');

  if (!fs.existsSync(dispatcher)) throw new Error('hook-dispatch.cjs not found at ' + dispatcher);

  const payload = JSON.stringify({
    hook_event_name: 'PreToolUse',
    tool_name: 'Bash',
    tool_input: { command: 'ls -la' },
    cwd: repoRoot,
  });

  const env = { ...process.env, NOMARK_MCP_GUARD_JUDGE: 'off' };
  delete env.ANTHROPIC_API_KEY;

  const samples = [];
  let lastStatus = null;
  for (let i = 0; i < opts.iterations + opts.warmup; i++) {
    const t0 = process.hrtime.bigint();
    const r = spawnSync(
      'node',
      [dispatcher, 'PreToolUse', '--registry', registry, '--hooks-dir', hooksDir],
      { input: payload, env, timeout: 30000, cwd: repoRoot }
    );
    const t1 = process.hrtime.bigint();
    lastStatus = r.status;
    if (i >= opts.warmup) samples.push(Number(t1 - t0) / 1e6);
  }

  const report = {
    meta: {
      node: process.version,
      event: 'PreToolUse',
      iterations: opts.iterations,
      warmup: opts.warmup,
      judge: 'off',
      measured_at: new Date().toISOString(),
      last_exit_status: lastStatus,
    },
    median_ms: round(median(samples)),
    p95_ms: round(percentile(samples, 95)),
    mean_ms: round(samples.reduce((a, b) => a + b, 0) / samples.length),
    budget_ms: 300,
    pass: percentile(samples, 95) < 300,
  };

  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`\nPreToolUse dispatch latency (${opts.iterations} iters, node ${report.meta.node}, judge=off)\n`);
    console.log(`  median: ${report.median_ms} ms`);
    console.log(`  p95:    ${report.p95_ms} ms  (budget: ${report.budget_ms} ms)`);
    console.log(`  mean:   ${report.mean_ms} ms`);
    console.log(`  last exit status: ${lastStatus}`);
    console.log(`\n  ${report.pass ? 'PASS' : 'FAIL'} — p95 ${report.pass ? '<' : '>='} ${report.budget_ms}ms\n`);
  }

  if (!report.pass) process.exitCode = 1;
}

main();
