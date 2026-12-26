// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Append-only JSONL ledger store for verdict chain records. Mirrors the
// local dev store shape of packages/method/chains/ledger/chain-ledger.jsonl:
// one canonical-JSON record per line, hash-chained, never rewritten in
// place. A record is only ever appended after `existing` re-verifies.

import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";

import { emitVerdictEvent, LedgerIntegrityError, verifyChain } from "./chain.js";
import type { VerdictChainRecord, VerdictEventInput } from "./types.js";

export { LedgerIntegrityError };

/** Read and parse every record from the ledger file, in append order. */
export function readLedger(ledgerPath: string): VerdictChainRecord[] {
  if (!existsSync(ledgerPath)) return [];
  const raw = readFileSync(ledgerPath, "utf8");
  return raw
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
    .map((line) => JSON.parse(line) as VerdictChainRecord);
}

/** Verify the on-disk chain end-to-end. Returns the verified record count. */
export function verifyLedgerFile(ledgerPath: string): number {
  return verifyChain(readLedger(ledgerPath));
}

/**
 * Emit one verdict event and persist it to `ledgerPath`. Content is hashed
 * before this function ever sees a record shape — only `span_hash` reaches
 * the appended line, never `input.content` itself.
 */
export function emitAndPersist(ledgerPath: string, input: VerdictEventInput): VerdictChainRecord {
  const existing = readLedger(ledgerPath);
  const record = emitVerdictEvent(existing, input);
  mkdirSync(dirname(ledgerPath), { recursive: true });
  appendFileSync(ledgerPath, `${JSON.stringify(record)}\n`, "utf8");
  return record;
}
