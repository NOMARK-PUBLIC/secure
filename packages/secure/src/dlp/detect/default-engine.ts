// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
/**
 * F-074 SEC-US-007 — default data-classification engine.
 *
 * The pluggable default behind the Detector contract: offline, sub-100ms,
 * pattern-library-driven. Boundary is `local` — it never sends content off-box —
 * yet it still honours the boundary gate (recursive property): if policy blocks
 * `local`, the engine refuses to run. Positions are returned for downstream
 * tokenization/redaction; plaintext never is (content-free span hashes only).
 */
import { resolveOverlaps, toMatches, type RawSpan } from "./internal.js"
import { loadDlpPatterns, patternClasses } from "./patterns.js"
import type { DetectContext, DetectionResult, Detector } from "./types.js"

export const DEFAULT_ENGINE_ID = "nomark-default"
export const DEFAULT_ENGINE_BOUNDARY = "local"

const patternVersion = loadDlpPatterns().version
export const DEFAULT_ENGINE_VERSION = `patterns@${patternVersion}`

function scan(text: string): RawSpan[] {
  const { rules } = loadDlpPatterns()
  const spans: RawSpan[] = []
  rules.forEach((rule, order) => {
    const re = new RegExp(rule.regex.source, rule.regex.flags)
    let m: RegExpExecArray | null
    while ((m = re.exec(text)) !== null) {
      const value = m[0]
      if (value.length === 0) {
        re.lastIndex++
        continue
      }
      if (rule.validate && !rule.validate(value)) continue
      spans.push({ start: m.index, end: m.index + value.length, class: rule.class, order })
    }
  })
  return spans
}

export function createDefaultEngine(): Detector {
  const classes = patternClasses()
  const detect = (text: string, ctx?: DetectContext): DetectionResult => {
    const base = {
      detector: DEFAULT_ENGINE_ID,
      version: DEFAULT_ENGINE_VERSION,
      boundary: DEFAULT_ENGINE_BOUNDARY,
    }
    // Recursive property: the policy governs its own detectors. Even a local
    // engine defers to a boundary block.
    if (ctx?.isBoundaryAllowed && !ctx.isBoundaryAllowed(DEFAULT_ENGINE_BOUNDARY)) {
      return { ...base, blocked: true, matches: [] }
    }
    if (typeof text !== "string" || text.length === 0) {
      return { ...base, blocked: false, matches: [] }
    }
    try {
      const chosen = resolveOverlaps(scan(text))
      return { ...base, blocked: false, matches: toMatches(text, DEFAULT_ENGINE_ID, chosen) }
    } catch (err) {
      // Fail-safe: a detection fault yields no matches, never a throw.
      return { ...base, blocked: false, matches: [], error: (err as Error).message }
    }
  }
  return {
    id: DEFAULT_ENGINE_ID,
    version: DEFAULT_ENGINE_VERSION,
    classes,
    boundary: DEFAULT_ENGINE_BOUNDARY,
    detect,
  }
}

/** Shared default-engine singleton. */
export const defaultEngine: Detector = createDefaultEngine()
