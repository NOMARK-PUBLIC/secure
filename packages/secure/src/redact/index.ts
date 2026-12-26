// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
/**
 * F-073 SEC-US-003 — redact subpackage barrel.
 *
 * NOTE: this is `src/redact/index.ts` (the redact-module barrel), NOT the
 * package root `src/index.ts` — the package root export/bin wiring is owned by
 * SEC-US-005. Boundary writers deep-import this module.
 */
export { redact } from './redact.js';
export type { RedactResult, RedactionMatch } from './redact.js';
export { emitSecurityEvent, securityLogPath } from './emit.js';
export type { EmitOptions, EmitResult, SecurityBoundary } from './emit.js';
export { DETECTORS } from './detectors.js';
export type { Detector } from './detectors.js';

import { redact, type RedactResult } from './redact.js';
import { emitSecurityEvent, type SecurityBoundary } from './emit.js';

/**
 * Convenience one-shot for egress boundaries: redact `text`, and if anything
 * was redacted, append a content-free audit event. Fail-open end to end — the
 * returned `text` is always safe to write, and logging faults never throw.
 */
export function redactForBoundary(
  text: unknown,
  boundary: SecurityBoundary,
  opts?: { projectDir?: string; meta?: Record<string, string | number | boolean | null> },
): RedactResult {
  const result = redact(text);
  if (result.redacted) {
    emitSecurityEvent({ boundary, result, projectDir: opts?.projectDir, meta: opts?.meta });
  }
  return result;
}
