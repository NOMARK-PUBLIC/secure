// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Hash-chain append + verify, reused from the chains-ledger pattern
// (packages/method/chains/ledger/chain_ledger.py): each record's prev_hash
// must equal the prior record's hash, and each record's own hash must equal
// the recomputed sha256 of its canonical body. A single flipped field in any
// stored record breaks the chain at that point and every record after it.

import { GENESIS_HASH, recordHash, spanHash } from "./hash.js";
import type { VerdictChainRecord, VerdictEventInput } from "./types.js";

export class LedgerIntegrityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "LedgerIntegrityError";
  }
}

/**
 * Re-walk the hash chain from genesis. Returns the verified record count.
 * Throws LedgerIntegrityError naming the first broken link — a tampered or
 * reordered record, anywhere in the chain, is detected here.
 */
export function verifyChain(records: readonly VerdictChainRecord[]): number {
  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < records.length; i++) {
    const rec = records[i];
    const idx = i + 1;
    if (rec === undefined || rec.prev_hash === undefined || rec.hash === undefined) {
      throw new LedgerIntegrityError(`record ${idx}: missing required field 'prev_hash' or 'hash'`);
    }
    if (rec.prev_hash !== expectedPrev) {
      throw new LedgerIntegrityError(
        `record ${idx}: prev_hash ${rec.prev_hash.slice(0, 12)}... does not match prior record hash ` +
          `${expectedPrev.slice(0, 12)}... (chain broken or record inserted/removed)`
      );
    }
    const recomputed = recordHash(rec as unknown as Record<string, unknown>);
    if (rec.hash !== recomputed) {
      throw new LedgerIntegrityError(
        `record ${idx}: stored hash ${rec.hash.slice(0, 12)}... != recomputed ${recomputed.slice(0, 12)}... (record tampered)`
      );
    }
    expectedPrev = rec.hash;
  }
  return records.length;
}

/**
 * Build the next content-free verdict record and link it to the verified
 * tail of `existing`. Refuses to extend a chain that does not already
 * verify — a corrupted ledger rejects new writes instead of papering over
 * the break.
 */
export function emitVerdictEvent(
  existing: readonly VerdictChainRecord[],
  input: VerdictEventInput
): VerdictChainRecord {
  verifyChain(existing);
  const prevHash = existing.length > 0 ? existing[existing.length - 1]!.hash : GENESIS_HASH;
  const body: Omit<VerdictChainRecord, "hash"> = {
    policy_hash: input.policyHash,
    class: input.class,
    boundary: input.boundary,
    verdict: input.verdict,
    detector_version: input.detectorVersion,
    span_hash: spanHash(input.content),
    ts: input.ts ?? new Date().toISOString(),
    prev_hash: prevHash,
  };
  const hash = recordHash(body);
  return { ...body, hash };
}
