// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Central memory-integrity ledger — append + verify (SEC-US-014).
//
// Append-only JSONL, hash-chained + HMAC'd. Each record links to the prior
// record's hash (chain: tamper/reorder/insert/delete evident) and carries an
// HMAC of that hash under the per-repo key (authentication: a record cannot be
// forged without the key). Reuses the chains-ledger walk from
// packages/method/chains/ledger/chain_ledger.py — the HMAC leg is the only
// addition over the DLP verdict chain.

import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs"
import { dirname, join } from "node:path"

import { GENESIS_HASH, recordBodyHash, recordHmac, sha256Hex } from "./crypto.js"
import { PRIVATE_DIR } from "./key.js"
import type { MemoryLedgerRecord, MemoryWriteInput } from "./types.js"

export const LEDGER_FILENAME = "memory-integrity.jsonl"

export class MemoryLedgerIntegrityError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "MemoryLedgerIntegrityError"
  }
}

export function memoryLedgerPath(root: string): string {
  return join(root, PRIVATE_DIR, LEDGER_FILENAME)
}

/** Read and parse every record from the ledger file, in append order. */
export function readMemoryLedger(ledgerPath: string): MemoryLedgerRecord[] {
  if (!existsSync(ledgerPath)) return []
  return readFileSync(ledgerPath, "utf8")
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
    .map((line) => JSON.parse(line) as MemoryLedgerRecord)
}

/**
 * Re-walk the chain from genesis: prev_hash links, recomputed body hash, and
 * HMAC over each record's hash. Throws MemoryLedgerIntegrityError naming the
 * first broken link. Returns the verified record count.
 */
export function verifyMemoryChain(records: readonly MemoryLedgerRecord[], key: string): number {
  let expectedPrev = GENESIS_HASH
  for (let i = 0; i < records.length; i++) {
    const rec = records[i]
    const idx = i + 1
    if (
      rec === undefined ||
      rec.prev_hash === undefined ||
      rec.hash === undefined ||
      rec.hmac === undefined
    ) {
      throw new MemoryLedgerIntegrityError(`record ${idx}: missing required field 'prev_hash', 'hash', or 'hmac'`)
    }
    if (rec.prev_hash !== expectedPrev) {
      throw new MemoryLedgerIntegrityError(
        `record ${idx}: prev_hash ${rec.prev_hash.slice(0, 12)}... does not match prior record hash ` +
          `${expectedPrev.slice(0, 12)}... (chain broken or record inserted/removed)`
      )
    }
    const recomputed = recordBodyHash(rec as unknown as Record<string, unknown>)
    if (rec.hash !== recomputed) {
      throw new MemoryLedgerIntegrityError(
        `record ${idx}: stored hash ${rec.hash.slice(0, 12)}... != recomputed ${recomputed.slice(0, 12)}... (record tampered)`
      )
    }
    if (rec.hmac !== recordHmac(rec as unknown as Record<string, unknown>, key)) {
      throw new MemoryLedgerIntegrityError(
        `record ${idx}: HMAC mismatch (record forged, or verified under the wrong key)`
      )
    }
    expectedPrev = rec.hash
  }
  return records.length
}

/** Build the next content-committed record linked to the verified tail of `existing`. */
export function buildMemoryRecord(
  existing: readonly MemoryLedgerRecord[],
  input: MemoryWriteInput,
  key: string
): MemoryLedgerRecord {
  const prevHash = existing.length > 0 ? existing[existing.length - 1]!.hash : GENESIS_HASH
  const body = {
    surface: input.surface,
    path: input.path,
    content_hash: sha256Hex(input.content),
    ts: input.ts ?? new Date().toISOString(),
    prev_hash: prevHash,
  }
  const hash = recordBodyHash(body)
  const hmac = recordHmac({ ...body, hash }, key)
  return { ...body, hash, hmac }
}

/**
 * Record one write event and persist it. Refuses to extend a chain that does
 * not already verify — a corrupted ledger rejects new writes instead of
 * papering over the break.
 */
export function recordMemoryWrite(
  root: string,
  input: MemoryWriteInput,
  key: string
): MemoryLedgerRecord {
  const lp = memoryLedgerPath(root)
  const existing = readMemoryLedger(lp)
  verifyMemoryChain(existing, key)
  const record = buildMemoryRecord(existing, input, key)
  mkdirSync(dirname(lp), { recursive: true })
  appendFileSync(lp, `${JSON.stringify(record)}\n`, "utf8")
  return record
}
