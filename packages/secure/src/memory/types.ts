// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Memory-integrity ledger types (SEC-US-014).
//
// The central memory-integrity ledger records a write event for each of the
// four signed memory surfaces. File surfaces (`.nomark/memory/`,
// `tasks/instincts/`, `tasks/lessons.md`) store the whole-file content hash and
// are verified by recomputing the current file hash against the latest ledger
// entry for that path. The MEE ledger (`.nomark/metrics/trust/ledger.jsonl`) is
// a JSONL surface — each write event chains per-entry and is verified by chain
// integrity rather than a whole-file recompute.

/** The four signed memory surfaces (Memory Firewall — PRD Phase 3). */
export type MemorySurface = "memory" | "instincts" | "lessons" | "mee-ledger"

/** One content-committed, hash-chained + HMAC'd write-event record. */
export type MemoryLedgerRecord = {
  readonly surface: MemorySurface
  /** Repo-relative POSIX path of the recorded surface content. */
  readonly path: string
  /** sha256 of the recorded content (whole file for file surfaces; the appended entry for JSONL). */
  readonly content_hash: string
  readonly ts: string
  /** Hash of the prior record — GENESIS_HASH for the first record. */
  readonly prev_hash: string
  /** sha256 of the canonical body (record minus `hash`/`hmac`). */
  readonly hash: string
  /** HMAC-SHA256 of `hash` under the per-repo key. */
  readonly hmac: string
}

/** Caller input for one write event. `content` is hashed immediately; the raw content never enters a record. */
export type MemoryWriteInput = {
  readonly surface: MemorySurface
  readonly path: string
  readonly content: string
  readonly ts?: string
}

/** Per-file-surface verification outcome. */
export type SurfaceVerifyResult = {
  readonly surface: MemorySurface
  readonly path: string
  readonly ok: boolean
  /** The latest recorded content hash for this path. */
  readonly expected: string
  /** The current on-disk content hash, or null when the file is missing. */
  readonly actual: string | null
}

/** Full verification report: chain integrity plus per-file-surface content checks. */
export type MemoryVerifyReport = {
  readonly chainVerified: number
  readonly surfaces: readonly SurfaceVerifyResult[]
  readonly ok: boolean
}
