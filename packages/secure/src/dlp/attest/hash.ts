// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Canonical hashing primitives for the verdict chain. Mirrors
// packages/method/chains/ledger/chain_ledger.py's record_hash: sha256 over
// canonical JSON (sorted keys, no whitespace) of the record with its own
// `hash` field removed.

import { createHash } from "node:crypto";

export const GENESIS_HASH = "0".repeat(64);

export function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

function sortKeysDeep(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeysDeep);
  if (value !== null && typeof value === "object") {
    const entries = Object.keys(value as Record<string, unknown>)
      .sort()
      .map((key) => [key, sortKeysDeep((value as Record<string, unknown>)[key])] as const);
    return Object.fromEntries(entries);
  }
  return value;
}

/** Sorted-key, whitespace-free JSON — the canonical form every hash commits to. */
export function canonicalize(record: Record<string, unknown>): string {
  return JSON.stringify(sortKeysDeep(record));
}

/** sha256 over the canonical record with its own `hash` field removed. */
export function recordHash(record: Record<string, unknown>): string {
  const { hash: _hash, ...body } = record;
  return sha256Hex(canonicalize(body));
}

/** Hash of a sensitive content span. The span itself is never persisted — only this. */
export function spanHash(content: string): string {
  return sha256Hex(content);
}
