// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Load-time memory provenance verification — types (F-074 Phase 3, US-015).
//
// The Memory Firewall verifies the provenance of the four *signed* memory
// surfaces before their content enters a session's context. The signing side
// (US-014) appends a hash-chained + HMAC'd record per write to the
// memory-integrity ledger; this side re-derives every record's hash, re-checks
// the chain, re-checks the HMAC against the local key, and compares each signed
// surface's current on-disk content hash against its latest ledger entry.
//
// Ledger record contract (shared with the US-014 writer — keep in lockstep):
//   { surface, path, content_hash, ts, prev_hash, hash, hmac }
//   - hash: sha256 over canonical JSON of the record with `hash` and `hmac`
//     removed (same canonicalize() the DLP verdict chain uses).
//   - hmac: HMAC-SHA256 over canonical JSON of the record with `hmac` removed
//     (i.e. it authenticates the hashed body *and* its hash), keyed by the
//     material in `.nomark/private/` — proves a key-holder wrote the entry.
//   - prev_hash: links to the prior record's `hash`; genesis = 64 zeros.

/** The four provenance-signed memory surfaces (PRD US-014). progress.md + resource graph are canary-only, not signed. */
export type SignedSurfaceId = "memory" | "instincts" | "lessons" | "mee-ledger";

/** One append record in the memory-integrity ledger. */
export type MemoryLedgerRecord = {
  readonly surface: SignedSurfaceId;
  /** Repo-relative path of the signed surface file. */
  readonly path: string;
  /** sha256 hex of the file's content at signing time. */
  readonly content_hash: string;
  readonly ts: string;
  readonly prev_hash: string;
  readonly hash: string;
  readonly hmac: string;
};

/**
 * Per-surface outcome.
 * - verified: chain ok, HMAC ok, on-disk content hash matches the latest entry.
 * - tampered: content hash differs from the signed hash (memory poisoning).
 * - unverifiable: HMAC invalid or the chain is broken at/before this entry
 *   (a forged or reordered record — provenance cannot be established).
 * - missing: the ledger references a path that no longer exists on disk.
 */
export type SurfaceStatus = "verified" | "tampered" | "unverifiable" | "missing";

export type SurfaceVerdict = {
  readonly surface: SignedSurfaceId;
  readonly path: string;
  readonly status: SurfaceStatus;
  readonly reason?: string;
  readonly ledgerContentHash?: string;
  readonly actualContentHash?: string;
};

export type VerifyReport = {
  /** false when no ledger exists yet — the firewall is inert (nothing signed to verify against). */
  readonly ledgerPresent: boolean;
  readonly chainOk: boolean;
  /** 1-based index of the first broken chain link, when chainOk is false. */
  readonly chainBreakIndex?: number;
  readonly verified: readonly SurfaceVerdict[];
  /** tampered + unverifiable — these must NOT be loaded (quarantine candidates). */
  readonly quarantine: readonly SurfaceVerdict[];
  readonly missing: readonly SurfaceVerdict[];
  readonly recordCount: number;
  readonly durationMs: number;
};

export type VerifyOptions = {
  /** Repo root the signed paths are resolved against. Defaults to process.cwd(). */
  readonly repoRoot?: string;
  /** Ledger path override. Defaults to `<repoRoot>/.nomark/private/memory-integrity.jsonl` (colocated with the key). */
  readonly ledgerPath?: string;
  /** Key path override. Defaults to `<repoRoot>/.nomark/private/memory-integrity.key`. */
  readonly keyPath?: string;
};
