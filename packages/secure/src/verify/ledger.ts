// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Memory-integrity ledger reader + canonical path resolution.

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { memoryLedgerPath } from "../memory/ledger.js";
import type { MemoryLedgerRecord } from "./types.js";

/**
 * Default ledger location, repo-relative. Delegates to the WRITER's canonical
 * path (memory/ledger.ts#memoryLedgerPath = .nomark/private/memory-integrity.jsonl)
 * — one source of truth so reader and writer paths can never drift (the ledger
 * MUST colocate beside the gitignored key in .nomark/private/). Overridable via
 * NOMARK_MEMORY_LEDGER or opts.
 */
export function defaultLedgerPath(repoRoot: string): string {
  return process.env["NOMARK_MEMORY_LEDGER"] ?? memoryLedgerPath(repoRoot);
}

/** Default key location, repo-relative. Overridable via NOMARK_MEMORY_KEY or opts. */
export function defaultKeyPath(repoRoot: string): string {
  return process.env["NOMARK_MEMORY_KEY"] ?? join(repoRoot, ".nomark", "private", "memory-integrity.key");
}

const REQUIRED_FIELDS = ["surface", "path", "content_hash", "ts", "prev_hash", "hash", "hmac"] as const;

/**
 * Read and parse the ledger JSONL. Canary and unrecognised non-record lines are
 * skipped (forward-compatibility rule). A line that looks like a record but is
 * missing a required field is a `malformed` entry — surfaced, not silently
 * dropped, because a broken record is a provenance signal, not noise.
 */
export function readLedger(ledgerPath: string): {
  present: boolean;
  records: MemoryLedgerRecord[];
  malformed: number;
} {
  if (!existsSync(ledgerPath)) return { present: false, records: [], malformed: 0 };

  const lines = readFileSync(ledgerPath, "utf8").split("\n");
  const records: MemoryLedgerRecord[] = [];
  let malformed = 0;

  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.length === 0) continue;
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      malformed++;
      continue;
    }
    if (parsed === null || typeof parsed !== "object") continue;
    const obj = parsed as Record<string, unknown>;
    // Skip canary / foreign record types (forward-compat).
    if ("_record_type" in obj || "_canary" in obj) continue;
    const hasAll = REQUIRED_FIELDS.every((f) => typeof obj[f] === "string");
    if (!hasAll) {
      malformed++;
      continue;
    }
    records.push(obj as unknown as MemoryLedgerRecord);
  }

  return { present: true, records, malformed };
}
