// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Attest (one-time baseline) + verify (SEC-US-014).
//
// `attestMemory` grandfathers the current state of every signed surface into
// the ledger as a trusted baseline — a repo that predates the firewall gets a
// clean starting anchor rather than a wall of "unverifiable" flags.
// `verifyMemory` re-walks the chain and then checks each file surface's current
// content against its latest recorded hash. JSONL surfaces are chain-verified
// only (they grow per-entry; there is no single whole-file hash to recompute).

import { existsSync, readFileSync } from "node:fs"
import { join } from "node:path"

import { sha256Hex } from "./crypto.js"
import { loadOrCreateMemoryKey, type LoadKeyOptions, readMemoryKey } from "./key.js"
import {
  MemoryLedgerIntegrityError,
  memoryLedgerPath,
  readMemoryLedger,
  recordMemoryWrite,
  verifyMemoryChain,
} from "./ledger.js"
import { listSurfaceFiles, MEE_LEDGER_PATH } from "./surfaces.js"
import type { MemoryLedgerRecord, MemoryVerifyReport, SurfaceVerifyResult } from "./types.js"

export type AttestOptions = LoadKeyOptions

/**
 * One-time trusted baseline: record the current content hash of every existing
 * file surface, plus a whole-file anchor for the MEE JSONL ledger. Safe to run
 * on a repo with no prior key (one is generated) or an existing ledger (records
 * simply extend the verified tail). Returns the number of records written.
 */
export function attestMemory(root: string, options: AttestOptions = {}): { attested: number } {
  const key = loadOrCreateMemoryKey(root, options)
  let attested = 0

  for (const file of listSurfaceFiles(root)) {
    const content = readFileSync(join(root, file.path), "utf8")
    recordMemoryWrite(root, { surface: file.surface, path: file.path, content }, key)
    attested++
  }

  const meeAbs = join(root, MEE_LEDGER_PATH)
  if (existsSync(meeAbs)) {
    recordMemoryWrite(
      root,
      { surface: "mee-ledger", path: MEE_LEDGER_PATH, content: readFileSync(meeAbs, "utf8") },
      key
    )
    attested++
  }

  const announce = options.announce ?? ((m: string) => console.error(m))
  announce(`nomark-secure: attested ${attested} memory surface record(s) as trusted baseline`)
  return { attested }
}

/**
 * Verify chain integrity, then verify each file surface's current content
 * against its latest recorded hash. Throws MemoryLedgerIntegrityError when no
 * key exists (attest first) or the chain itself is broken; returns an ok:false
 * report when a file's content has drifted from its record.
 */
export function verifyMemory(root: string): MemoryVerifyReport {
  const key = readMemoryKey(root)
  if (key === null) {
    throw new MemoryLedgerIntegrityError(
      "no memory-integrity key in .nomark/private/ — run `nomark-secure memory attest` first"
    )
  }

  const records = readMemoryLedger(memoryLedgerPath(root))
  const chainVerified = verifyMemoryChain(records, key)

  // Latest record per file-surface path (JSONL surfaces are chain-verified only).
  const latest = new Map<string, MemoryLedgerRecord>()
  for (const rec of records) {
    if (rec.surface === "mee-ledger") continue
    latest.set(rec.path, rec)
  }

  const surfaces: SurfaceVerifyResult[] = []
  let ok = true
  for (const [path, rec] of latest) {
    const abs = join(root, path)
    const actual = existsSync(abs) ? sha256Hex(readFileSync(abs, "utf8")) : null
    const pass = actual === rec.content_hash
    if (!pass) ok = false
    surfaces.push({ surface: rec.surface, path, ok: pass, expected: rec.content_hash, actual })
  }

  return { chainVerified, surfaces, ok }
}
