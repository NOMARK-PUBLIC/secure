// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
/**
 * F-073 SEC-US-003 — outbound secrets redaction engine.
 *
 * `redact(text)` scans outbound context for credential material and replaces
 * each hit in place with `[REDACTED:<detector>]`. It is fail-open by contract:
 * any internal error returns the ORIGINAL text with an empty match set, so a
 * redaction fault can never block or corrupt the caller's write (a blocked
 * progress.md write is worse than a logged leak — PRD Component 2).
 *
 * Match metadata is content-free: only the detector id and a sha256 span hash
 * are returned, never the plaintext secret (PRD FR-8).
 */
import { createHash } from 'node:crypto';
import { DETECTORS, type Detector } from './detectors.js';

export type RedactionMatch = {
  readonly detector: string;
  readonly span_hash: string;
};

export type RedactResult = {
  /** input with every detected secret replaced by [REDACTED:<detector>] */
  readonly text: string;
  /** content-free record of what was redacted */
  readonly matches: readonly RedactionMatch[];
  /** true when at least one secret was redacted */
  readonly redacted: boolean;
  /** set only when the fail-open path swallowed an internal error */
  readonly error?: string;
};

type Candidate = { start: number; end: number; id: string; value: string };

function sha256(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function collect(text: string, detectors: readonly Detector[]): Candidate[] {
  const out: Candidate[] = [];
  for (const d of detectors) {
    const re = new RegExp(d.pattern.source, d.pattern.flags.includes('g') ? d.pattern.flags : d.pattern.flags + 'g');
    let m: RegExpExecArray | null;
    while ((m = re.exec(text)) !== null) {
      const value = m[0];
      if (value.length === 0) { re.lastIndex++; continue; } // guard against zero-width loops
      if (d.validate && !d.validate(value)) continue;
      out.push({ start: m.index, end: m.index + value.length, id: d.id, value });
    }
  }
  return out;
}

/** Earliest start wins; on equal start the longer span wins; then list order. */
function resolveOverlaps(cands: Candidate[]): Candidate[] {
  const order = new Map<string, number>();
  DETECTORS.forEach((d, i) => order.set(d.id, i));
  const sorted = cands.slice().sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start;
    const lenA = a.end - a.start;
    const lenB = b.end - b.start;
    if (lenA !== lenB) return lenB - lenA;
    return (order.get(a.id) ?? 0) - (order.get(b.id) ?? 0);
  });
  const chosen: Candidate[] = [];
  let lastEnd = -1;
  for (const c of sorted) {
    if (c.start >= lastEnd) {
      chosen.push(c);
      lastEnd = c.end;
    }
  }
  return chosen;
}

export function redact(text: unknown): RedactResult {
  if (typeof text !== 'string' || text.length === 0) {
    return { text: text as string, matches: [], redacted: false };
  }
  try {
    const chosen = resolveOverlaps(collect(text, DETECTORS));
    if (chosen.length === 0) {
      return { text, matches: [], redacted: false };
    }
    let out = '';
    let cursor = 0;
    const matches: RedactionMatch[] = [];
    for (const c of chosen) {
      out += text.slice(cursor, c.start) + `[REDACTED:${c.id}]`;
      cursor = c.end;
      matches.push({ detector: c.id, span_hash: sha256(c.value) });
    }
    out += text.slice(cursor);
    return { text: out, matches, redacted: true };
  } catch (err) {
    // Fail-open: never block the caller's write on a redaction fault.
    return { text, matches: [], redacted: false, error: (err as Error).message };
  }
}
