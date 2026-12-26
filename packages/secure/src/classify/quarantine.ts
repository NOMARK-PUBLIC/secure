// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Quarantine record writer (F-073 SEC-US-002).
//
// When the inbound guard returns a high-severity verdict, the offending content
// is isolated to `.nomark/quarantine/` as a self-describing JSON record:
// classification metadata + a sha256 of the content (audit linkage) + the
// content itself. Quarantine deliberately preserves the content — it is moved
// aside for review, not silently dropped — while the content-free audit event
// lands in `.nomark/metrics/security.jsonl` (FR3/FR8, wired at the hook layer).

import { createHash, randomBytes } from "node:crypto"
import { mkdirSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import type { Category, ClassifyResult, Verdict } from "./types"

export type QuarantineInput = {
  sourceType: string
  source: string
  content: string
  result: ClassifyResult
  unit?: string
}

export type QuarantineRecord = {
  ts: string
  unit: string
  sourceType: string
  source: string
  verdict: Verdict
  confidence: number
  category: Category | null
  matchedRule: string | null
  contentHash: string
  contentBytes: number
  content: string
}

export type QuarantineOptions = {
  root?: string
  now?: () => Date
}

export function quarantineDir(root?: string): string {
  const resolved = root ?? process.env.NOMARK_QUARANTINE_ROOT ?? process.cwd()
  return join(resolved, ".nomark", "quarantine")
}

export function writeQuarantineRecord(
  input: QuarantineInput,
  opts?: QuarantineOptions
): { path: string; record: QuarantineRecord } {
  const dir = quarantineDir(opts?.root)
  mkdirSync(dir, { recursive: true })

  const at = opts?.now ? opts.now() : new Date()
  const contentHash = createHash("sha256").update(input.content, "utf8").digest("hex")

  const record: QuarantineRecord = {
    ts: at.toISOString(),
    unit: input.unit ?? "post-tool-use",
    sourceType: input.sourceType,
    source: input.source,
    verdict: input.result.verdict,
    confidence: input.result.confidence,
    category: input.result.category,
    matchedRule: input.result.matchedRule,
    contentHash,
    contentBytes: Buffer.byteLength(input.content, "utf8"),
    content: input.content,
  }

  // Filename: sortable timestamp + short content hash + a random nonce so two
  // records written in the same millisecond never collide.
  const stamp = record.ts.replace(/[:.]/g, "-")
  const nonce = randomBytes(3).toString("hex")
  const filename = `${stamp}-${contentHash.slice(0, 12)}-${nonce}.json`
  const path = join(dir, filename)
  writeFileSync(path, `${JSON.stringify(record, null, 2)}\n`, "utf8")

  return { path, record }
}
