// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
/**
 * F-074 SEC-US-007 — Presidio reference adapter (recursive-property proof).
 *
 * Microsoft Presidio can run as a cloud/off-box PII service. This reference
 * adapter models that: it declares boundary `vendor:presidio-cloud` and, before
 * doing ANY off-box work, consults the boundary gate with its OWN boundary. A
 * policy block on that boundary prevents the adapter from running and the
 * transport is never invoked — no detector can exfiltrate what the policy
 * protects. The `transport` is injected so real Presidio wiring (HTTP client)
 * is a config concern, not baked into the contract.
 */
import { resolveOverlaps, sha256, toMatches, type RawSpan } from "./internal.js"
import type { DetectContext, DetectionResult, Detector } from "./types.js"

export const PRESIDIO_BOUNDARY = "vendor:presidio-cloud"
export const PRESIDIO_ID = "vendor:presidio"

/** A raw Presidio result span (class + offsets). The transport is what sends content off-box. */
export type PresidioSpan = { class: string; start: number; end: number }
export type PresidioTransport = (text: string, ctx?: DetectContext) => readonly PresidioSpan[]

export type PresidioAdapterOptions = {
  readonly transport: PresidioTransport
  /** override the reported version (defaults to the reference tag) */
  readonly version?: string
  /** classes the adapter is configured to emit */
  readonly classes?: readonly string[]
}

const DEFAULT_CLASSES = ["pii", "phi", "pci"] as const

export function createPresidioAdapter(opts: PresidioAdapterOptions): Detector {
  const version = opts.version ?? "presidio-ref@1"
  const classes = opts.classes ?? [...DEFAULT_CLASSES]

  const detect = (text: string, ctx?: DetectContext): DetectionResult => {
    const base = { detector: PRESIDIO_ID, version, boundary: PRESIDIO_BOUNDARY }

    // Recursive property — enforced BEFORE any content is handed to the
    // off-box transport. Gate false => hard stop, zero exfiltration.
    if (ctx?.isBoundaryAllowed && !ctx.isBoundaryAllowed(PRESIDIO_BOUNDARY)) {
      return { ...base, blocked: true, matches: [] }
    }
    if (typeof text !== "string" || text.length === 0) {
      return { ...base, blocked: false, matches: [] }
    }
    try {
      const raw = opts.transport(text, ctx) ?? []
      const spans: RawSpan[] = raw
        .filter((s) => s.end > s.start && s.start >= 0 && s.end <= text.length)
        .map((s, order) => ({ start: s.start, end: s.end, class: s.class, order }))
      const chosen = resolveOverlaps(spans)
      return { ...base, blocked: false, matches: toMatches(text, PRESIDIO_ID, chosen) }
    } catch (err) {
      // Fail-closed: a transport fault yields no matches (and no leak).
      return { ...base, blocked: false, matches: [], error: (err as Error).message }
    }
  }

  return { id: PRESIDIO_ID, version, classes, boundary: PRESIDIO_BOUNDARY, detect }
}

// Re-exported so adapters that build their own spans can hash consistently.
export { sha256 }
