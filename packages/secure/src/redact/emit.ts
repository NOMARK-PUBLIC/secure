// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
/**
 * F-073 SEC-US-003 — security audit event emission.
 *
 * Every redaction that fires at an egress boundary appends one content-free
 * event to `.nomark/metrics/security.jsonl` (PRD FR-3: guard events are
 * auditable records feeding the integrity plane). The event carries detector
 * ids + span hashes only — never the plaintext secret (PRD FR-8).
 *
 * Emission is fail-open: a logging fault is swallowed and reported in the
 * return value, never thrown, so it can never block the caller's write.
 */
import { appendFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import type { RedactResult } from './redact.js';

export type SecurityBoundary =
  | 'transcript'
  | 'thinking'
  | 'relay'
  | 'brief'
  | 'progress'
  | string;

export type EmitOptions = {
  readonly boundary: SecurityBoundary;
  readonly result: RedactResult;
  /** repo root; defaults to CLAUDE_PROJECT_DIR then cwd */
  readonly projectDir?: string;
  /** optional non-sensitive context (e.g. { file: 'relay-...json' }) */
  readonly meta?: Record<string, string | number | boolean | null>;
};

export type EmitResult = {
  readonly logged: boolean;
  readonly path?: string;
  readonly error?: string;
};

export function securityLogPath(projectDir?: string): string {
  const root = projectDir || process.env.CLAUDE_PROJECT_DIR || process.cwd();
  return join(root, '.nomark', 'metrics', 'security.jsonl');
}

export function emitSecurityEvent(opts: EmitOptions): EmitResult {
  const { boundary, result } = opts;
  if (!result || !result.matches || result.matches.length === 0) {
    return { logged: false };
  }
  const logPath = securityLogPath(opts.projectDir);
  try {
    const event = {
      ts: new Date().toISOString(),
      kind: 'secret-redaction',
      boundary,
      count: result.matches.length,
      detectors: result.matches.map((m) => ({ detector: m.detector, span_hash: m.span_hash })),
      write: 'succeeded',
      ...(opts.meta ? { meta: opts.meta } : {}),
    };
    mkdirSync(join(logPath, '..'), { recursive: true });
    appendFileSync(logPath, JSON.stringify(event) + '\n');
    return { logged: true, path: logPath };
  } catch (err) {
    // Fail-open: audit-log failure must not block the caller's write.
    try {
      process.stderr.write(`[secure/redact] security.jsonl append failed: ${(err as Error).message}\n`);
    } catch { /* stderr unavailable — swallow */ }
    return { logged: false, error: (err as Error).message };
  }
}
