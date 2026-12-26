// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Load-time memory provenance verification core (US-015).
//
// Pure of side effects: it reads the ledger, key, and signed files and returns
// a VerifyReport. The SessionStart hook consumes this report to quarantine the
// `quarantine` set before any memory content is loaded. Keeping the decision
// logic here (typed, unit-tested) and the file-moving in the hook keeps the
// destructive step thin and the classification rigorous.

import { existsSync, readFileSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { GENESIS_HASH, canonicalize, sha256Hex } from "../dlp/attest/hash.js";
import { hmacValid, readKey } from "./hmac.js";
import { defaultKeyPath, defaultLedgerPath, readLedger } from "./ledger.js";
import type { MemoryLedgerRecord, SurfaceVerdict, VerifyOptions, VerifyReport } from "./types.js";

/** sha256 over the record's canonical body with both `hash` and `hmac` removed — the chain body. */
function chainBodyHash(record: MemoryLedgerRecord): string {
  const { hash: _hash, hmac: _hmac, ...body } = record as unknown as Record<string, unknown>;
  return sha256Hex(canonicalize(body));
}

function fileContentHash(absPath: string): string | null {
  if (!existsSync(absPath)) return null;
  return sha256Hex(readFileSync(absPath, "utf8"));
}

/**
 * Verify chain integrity, per-entry HMAC provenance, and on-disk content
 * matching for every signed surface. See types.ts for the ledger contract.
 */
export function verifySurfaces(opts: VerifyOptions = {}): VerifyReport {
  const start = Date.now();
  const repoRoot = opts.repoRoot ?? process.cwd();
  const ledgerPath = opts.ledgerPath ?? defaultLedgerPath(repoRoot);
  const keyPath = opts.keyPath ?? defaultKeyPath(repoRoot);

  const { present, records } = readLedger(ledgerPath);
  if (!present) {
    return {
      ledgerPresent: false,
      chainOk: true,
      verified: [],
      quarantine: [],
      missing: [],
      recordCount: 0,
      durationMs: Date.now() - start,
    };
  }

  // Walk the chain. A record is chain-valid only if every record up to and
  // including it links and hashes correctly (one break invalidates the tail).
  const chainValid: boolean[] = new Array(records.length).fill(false);
  let expectedPrev = GENESIS_HASH;
  let broken = false;
  let chainBreakIndex: number | undefined;
  for (let i = 0; i < records.length; i++) {
    const rec = records[i]!;
    const linkOk = !broken && rec.prev_hash === expectedPrev && rec.hash === chainBodyHash(rec);
    chainValid[i] = linkOk;
    if (!linkOk && !broken) {
      broken = true;
      chainBreakIndex = i + 1;
    }
    // Continue the walk from the stored hash so later prev_hash links are still
    // evaluated (they will fail once the chain is broken, which is correct).
    expectedPrev = rec.hash;
  }

  const key = existsSync(keyPath) ? readKey(keyPath) : null;

  // Latest record per signed path (last occurrence in append order).
  const latest = new Map<string, number>();
  for (let i = 0; i < records.length; i++) latest.set(records[i]!.path, i);

  const verified: SurfaceVerdict[] = [];
  const quarantine: SurfaceVerdict[] = [];
  const missing: SurfaceVerdict[] = [];

  for (const [path, idx] of latest) {
    const rec = records[idx]!;
    const base = { surface: rec.surface, path } as const;

    if (!chainValid[idx]) {
      quarantine.push({ ...base, status: "unverifiable", reason: "hash chain broken at or before this entry" });
      continue;
    }
    if (key === null || !hmacValid(rec as unknown as Record<string, unknown>, key)) {
      quarantine.push({
        ...base,
        status: "unverifiable",
        reason: key === null ? "signing key absent — provenance cannot be established" : "HMAC invalid — entry not signed by the key",
      });
      continue;
    }

    const absPath = isAbsolute(path) ? path : join(repoRoot, path);
    const actual = fileContentHash(absPath);
    if (actual === null) {
      missing.push({ ...base, status: "missing", reason: "signed file no longer exists on disk", ledgerContentHash: rec.content_hash });
      continue;
    }
    if (actual !== rec.content_hash) {
      quarantine.push({
        ...base,
        status: "tampered",
        reason: "on-disk content hash does not match the signed hash",
        ledgerContentHash: rec.content_hash,
        actualContentHash: actual,
      });
      continue;
    }
    verified.push({ ...base, status: "verified", ledgerContentHash: rec.content_hash, actualContentHash: actual });
  }

  return {
    ledgerPresent: true,
    chainOk: !broken,
    ...(chainBreakIndex !== undefined ? { chainBreakIndex } : {}),
    verified,
    quarantine,
    missing,
    recordCount: records.length,
    durationMs: Date.now() - start,
  };
}
