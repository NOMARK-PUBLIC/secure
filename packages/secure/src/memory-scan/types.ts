// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import type { ClassifyResult } from "../classify/types.js"

// A single unit of memory content about to enter context (a memory file, an
// instinct entry, a lessons.md section, an MEE ledger line, ...). `path` is
// repo-relative or absolute — scanMemoryFile fills `content` from disk.
export type MemoryEntry = {
  surface: string
  path: string
  content: string
}

export type MemoryScanVerdict = "loaded" | "quarantined"

export type MemoryScanEntryResult = {
  surface: string
  path: string
  verdict: MemoryScanVerdict
  classify: ClassifyResult
  quarantinePath?: string
}

export type MemoryScanSummary = {
  results: MemoryScanEntryResult[]
  loaded: MemoryScanEntryResult[]
  quarantined: MemoryScanEntryResult[]
  durationMs: number
}

export type MemoryScanOptions = {
  // Quarantine write root — forwarded to writeQuarantineRecord (defaults to
  // NOMARK_QUARANTINE_ROOT / cwd, same resolution as the classify pipeline).
  root?: string
  now?: () => Date
  clock?: () => number
}
