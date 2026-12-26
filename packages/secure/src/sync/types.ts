// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Sync-boundary verification (SEC-US-018, Phase 3 — Memory Firewall).
//
// No remote-memory ingest path exists yet. Owner decision (PRD Clarifications,
// US-018): attribute at export, verify at pull — the export leg
// (graph-portfolio-sync) stamps {repo, key_id} origin attribution on synced
// memory-bearing content now, so a real ingest path lands with the
// verification gate already in place.
//
// Content-free (FR-8): the attribution sidecar carries hashes + metadata
// only — never the memory content itself.

/** Per-project attribution sidecar written alongside synced memory content. */
export type SyncAttribution = {
  /** Origin repo identifier (git remote URL, or a stable fallback identifier). */
  repo: string
  /** Deterministic provenance tag derived from `repo` — not a cryptographic signature. */
  key_id: string
  /** ISO-8601 timestamp of the export. */
  synced_at: string
  /** relative file path -> sha256 hex of its content, at export time. */
  files: Record<string, string>
}

/** Result of verifying a synced project directory against its attribution sidecar. */
export type SyncVerifyResult = {
  verified: boolean
  /** Origin repo, when knowable — populated even on a REJECT so the origin can be named. */
  repo: string | null
  reason: string | null
  checked: number
  failed: string[]
}
