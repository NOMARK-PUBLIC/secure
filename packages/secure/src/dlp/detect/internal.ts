// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
/**
 * F-074 SEC-US-007 — shared detection internals: content-free hashing and
 * overlap resolution (same tie-break as the redact engine: earliest start,
 * then longest span, then producer order).
 */
import { createHash } from "node:crypto"
import type { DetectionMatch } from "./types.js"

export function sha256(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex")
}

export type RawSpan = { start: number; end: number; class: string; order: number }

/** Earliest start wins; on equal start the longer span wins; then producer order. */
export function resolveOverlaps(spans: RawSpan[]): RawSpan[] {
  const sorted = spans.slice().sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start
    const lenA = a.end - a.start
    const lenB = b.end - b.start
    if (lenA !== lenB) return lenB - lenA
    return a.order - b.order
  })
  const chosen: RawSpan[] = []
  let lastEnd = -1
  for (const s of sorted) {
    if (s.start >= lastEnd) {
      chosen.push(s)
      lastEnd = s.end
    }
  }
  return chosen
}

/** Builds content-free matches from resolved spans over the source text. */
export function toMatches(text: string, detector: string, spans: RawSpan[]): DetectionMatch[] {
  return spans.map((s) => ({
    class: s.class,
    detector,
    start: s.start,
    end: s.end,
    span_hash: sha256(text.slice(s.start, s.end)),
  }))
}
