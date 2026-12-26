// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Memory-integrity crypto primitives (SEC-US-014).
//
// NO new crypto primitives: sha256 + canonical-JSON hashing are reused
// verbatim from the chains-ledger pattern (../dlp/attest/hash.ts, itself a
// mirror of packages/method/chains/ledger/chain_ledger.py). This module adds
// only the HMAC leg — node:crypto's createHmac — which authenticates each
// chained record: the sha256 chain proves order/immutability, the HMAC proves
// the record was written by a holder of the per-repo key in .nomark/private/.

import { createHmac } from "node:crypto"

import { canonicalize, GENESIS_HASH, sha256Hex } from "../dlp/attest/hash.js"

export { canonicalize, GENESIS_HASH, sha256Hex }

/**
 * Decode key material to bytes: a hex-digit string is decoded to its raw bytes
 * (the correct use of a hex-encoded key), anything else is raw UTF-8. Mirrors
 * the reader (verify/hmac.ts#readKey) exactly so writer and reader derive the
 * identical key from the same file — a divergence here silently breaks every
 * cross-unit HMAC (BLOCKED-P3-INTEG Defect 2).
 */
export function decodeKey(key: string): Buffer {
  if (key.length > 0 && key.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(key)) {
    return Buffer.from(key, "hex")
  }
  return Buffer.from(key, "utf8")
}

/** HMAC-SHA256 of `message` under the decoded key, hex-encoded. node:crypto only — no new primitive. */
export function hmacSha256Hex(key: string, message: string): string {
  return createHmac("sha256", decodeKey(key)).update(message, "utf8").digest("hex")
}

/**
 * sha256 over the canonical record body — the record with its own `hash` and
 * `hmac` fields removed. Identical construction to the chains-ledger record
 * hash; a single flipped body field breaks this hash and the chain after it.
 */
export function recordBodyHash(record: Record<string, unknown>): string {
  const { hash: _hash, hmac: _hmac, ...body } = record
  return sha256Hex(canonicalize(body))
}

/**
 * The record's provenance HMAC: HMAC-SHA256 over the canonical record body with
 * only its own `hmac` field removed — authenticating the hashed body AND its
 * `hash`. Byte-for-byte identical to the reader (verify/hmac.ts#computeHmac):
 * the SAME record + key yields the SAME HMAC on both sides of the seam.
 */
export function recordHmac(record: Record<string, unknown>, key: string): string {
  const { hmac: _hmac, ...body } = record
  return hmacSha256Hex(key, canonicalize(body))
}
