// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// HMAC provenance primitives for the memory-integrity ledger.
//
// The ledger's hash chain proves *order and integrity*; the HMAC proves
// *authorship* — only a holder of the key in `.nomark/private/` can produce a
// record whose HMAC validates. A record with a valid hash but an invalid HMAC
// is a forgery: its content was hashed correctly but not signed by the key.

import { createHmac, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import { canonicalize } from "../dlp/attest/hash.js";

/**
 * Read raw key material. A file of hex digits is decoded to bytes; anything
 * else is used as raw UTF-8 key bytes. Trailing whitespace/newlines are
 * stripped so an editor-added newline never changes the key.
 */
export function readKey(keyPath: string): Buffer {
  const raw = readFileSync(keyPath, "utf8").trim();
  if (raw.length > 0 && raw.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(raw)) {
    return Buffer.from(raw, "hex");
  }
  return Buffer.from(raw, "utf8");
}

/** HMAC-SHA256 over the record's canonical body with its own `hmac` field removed. */
export function computeHmac(record: Record<string, unknown>, key: Buffer): string {
  const { hmac: _hmac, ...body } = record;
  return createHmac("sha256", key).update(canonicalize(body), "utf8").digest("hex");
}

/** Constant-time comparison of the stored HMAC against the recomputed one. */
export function hmacValid(record: Record<string, unknown>, key: Buffer): boolean {
  const stored = record["hmac"];
  if (typeof stored !== "string" || stored.length === 0) return false;
  const expected = computeHmac(record, key);
  if (stored.length !== expected.length) return false;
  return timingSafeEqual(Buffer.from(stored, "utf8"), Buffer.from(expected, "utf8"));
}
