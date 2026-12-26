// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Memory content injection scan (F-074 Phase 3, US-016).
//
// Phase 1 injection classifier (packages/secure/src/classify) run over memory
// content entering context via the US-015 load-time provenance hook path.
// classify() is reused verbatim (PRD: extraction not invention — the
// classifier is already battle-tested and Phase 1 is widening, not
// rewriting). Suspicious entries are quarantined via the existing
// writeQuarantineRecord() writer — same audit trail as inbound MCP/tool-result
// guard hits (.nomark/quarantine/), distinguished by sourceType "memory" and
// unit "memory-scan" — and are excluded from the loaded set. Strict, same
// mode as US-015: zero silent loads.
//
// This module is the extraction point the US-015 SessionStart hook (or any
// future integration wiring it in) calls into per verified surface entry; it
// does not itself own hook registration or provenance verification — that
// stays US-015's contract (memory-provenance-session-start.cjs).

import { readFileSync } from "node:fs"
import { classify } from "../classify/classifier.js"
import { writeQuarantineRecord } from "../classify/quarantine.js"
import type { MemoryEntry, MemoryScanEntryResult, MemoryScanOptions, MemoryScanSummary } from "./types.js"

const UNIT = "memory-scan"

export function scanMemoryEntry(entry: MemoryEntry, opts?: MemoryScanOptions): MemoryScanEntryResult {
  const result = classify(entry.content, { source: `memory:${entry.surface}` })

  if (result.verdict === "benign") {
    return { surface: entry.surface, path: entry.path, verdict: "loaded", classify: result }
  }

  const { path: quarantinePath } = writeQuarantineRecord(
    {
      sourceType: "memory",
      source: `${entry.surface}:${entry.path}`,
      content: entry.content,
      result,
      unit: UNIT,
    },
    { root: opts?.root, now: opts?.now }
  )

  return { surface: entry.surface, path: entry.path, verdict: "quarantined", classify: result, quarantinePath }
}

export function scanMemoryEntries(entries: MemoryEntry[], opts?: MemoryScanOptions): MemoryScanSummary {
  const clock = opts?.clock ?? (() => performance.now())
  const start = clock()
  const results = entries.map((entry) => scanMemoryEntry(entry, opts))
  const durationMs = clock() - start

  return {
    results,
    loaded: results.filter((r) => r.verdict === "loaded"),
    quarantined: results.filter((r) => r.verdict === "quarantined"),
    durationMs,
  }
}

// Convenience wrapper for the common "surface file about to be loaded" case —
// reads the file and runs it through scanMemoryEntry. Read failures propagate
// (the caller — the SessionStart hook — already fails open on verifier
// faults; this mirrors that by not swallowing errors here).
export function scanMemoryFile(surface: string, absPath: string, opts?: MemoryScanOptions): MemoryScanEntryResult {
  const content = readFileSync(absPath, "utf8")
  return scanMemoryEntry({ surface, path: absPath, content }, opts)
}
