// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// F-074 SEC-US-010 — reversible PII tokenization.
//
// tokenize() replaces PII matches in outbound text with `[PII:<category>:n]`
// placeholders, recording the mapping in the caller-supplied SessionVault.
// detokenize() reverses it exactly using the same vault. Unlike redact()
// (one-way, secrets), this is designed to round-trip byte-for-byte.

import type { PiiDetector } from "./detectors.js"
import { PII_DETECTORS } from "./detectors.js"
import type { SessionVault } from "./vault.js"

export type TokenizeMatch = {
  readonly category: string
  readonly placeholder: string
}

export type TokenizeResult = {
  readonly text: string
  readonly matches: readonly TokenizeMatch[]
  readonly tokenized: boolean
}

type Candidate = { start: number; end: number; category: string; value: string }

function collect(text: string, detectors: readonly PiiDetector[]): Candidate[] {
  const out: Candidate[] = []
  for (const d of detectors) {
    const re = new RegExp(d.pattern.source, d.pattern.flags.includes("g") ? d.pattern.flags : `${d.pattern.flags}g`)
    let m: RegExpExecArray | null
    while ((m = re.exec(text)) !== null) {
      const value = m[0]
      if (value.length === 0) {
        re.lastIndex++
        continue
      }
      out.push({ start: m.index, end: m.index + value.length, category: d.category, value })
    }
  }
  return out
}

/** Earliest start wins; on equal start the longer span wins; then detector list order. */
function resolveOverlaps(cands: Candidate[]): Candidate[] {
  const order = new Map<string, number>()
  PII_DETECTORS.forEach((d, i) => order.set(d.category, i))
  const sorted = cands.slice().sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start
    const lenA = a.end - a.start
    const lenB = b.end - b.start
    if (lenA !== lenB) return lenB - lenA
    return (order.get(a.category) ?? 0) - (order.get(b.category) ?? 0)
  })
  const chosen: Candidate[] = []
  let lastEnd = -1
  for (const c of sorted) {
    if (c.start >= lastEnd) {
      chosen.push(c)
      lastEnd = c.end
    }
  }
  return chosen
}

export function tokenize(text: unknown, vault: SessionVault): TokenizeResult {
  if (typeof text !== "string" || text.length === 0) {
    return { text: text as string, matches: [], tokenized: false }
  }
  const chosen = resolveOverlaps(collect(text, PII_DETECTORS))
  if (chosen.length === 0) {
    return { text, matches: [], tokenized: false }
  }
  let out = ""
  let cursor = 0
  const matches: TokenizeMatch[] = []
  for (const c of chosen) {
    const placeholder = vault.add(c.category, c.value)
    out += text.slice(cursor, c.start) + placeholder
    cursor = c.end
    matches.push({ category: c.category, placeholder })
  }
  out += text.slice(cursor)
  return { text: out, matches, tokenized: true }
}

const PLACEHOLDER_RE = /\[PII:[A-Za-z0-9_]+:\d+\]/g

export function detokenize(text: unknown, vault: SessionVault): string {
  if (typeof text !== "string" || text.length === 0) return text as string
  return text.replace(PLACEHOLDER_RE, (placeholder) => vault.resolve(placeholder) ?? placeholder)
}
