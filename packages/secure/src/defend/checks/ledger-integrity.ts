// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Intent: prove the memory-integrity ledger still verifies end to end under its key, has not
// been rolled back since the anchor last seen, and is not being verified against an
// environment-substituted key or ledger.
// Failure Mode: never throws and never writes. A ledger that cannot be read or parsed is a
// chain finding; any other internal error returns ran=false with the reason.
// Validation: pnpm exec vitest run src/defend/__tests__/checks.test.ts
// src/defend/__tests__/checks-partial.test.ts passes; the second holds the link, special-file
// and oversize cases.
// Trust Boundary: the ledger file is untrusted input. An error from parsing or verifying it
// contributes at most its record number to a summary, never its text. A ledger or key that
// is a link, a special file or over MAX_MEMORY_LEDGER_BYTES is reported and not read, so a
// planted FIFO or device cannot hang or exhaust the check. The memory module then opens the
// path by name; a swap between that look and its read is not closed here.
// Invariants: every finding is anchored to .nomark/private/memory-integrity.jsonl.

import { existsSync, lstatSync } from "node:fs"
import { memoryKeyPath, readMemoryKey } from "../../memory/key.js"
import { memoryLedgerPath, readMemoryLedger, verifyMemoryChain } from "../../memory/ledger.js"
import type { MemoryLedgerRecord } from "../../memory/types.js"
import { rotationJournalPath } from "../remediate/rotate-key.js"
import type { CheckContext, CheckOutcome, Finding, MemoryLedgerAnchor } from "../types.js"

const LEDGER_KEY = ".nomark/private/memory-integrity.jsonl"
const MAX_MEMORY_LEDGER_BYTES = 64 * 1024 * 1024

/** True when something other than a regular file of readable size stands at the path. */
function unreadable(path: string): boolean {
  try {
    const st = lstatSync(path)
    return !st.isFile() || st.size > MAX_MEMORY_LEDGER_BYTES
  } catch {
    return false
  }
}

function finding(rule: string, severity: Finding["severity"], summary: string, escalation: string | null): Finding {
  return { check: "ledger-integrity", rule, severity, asset_keys: [LEDGER_KEY], summary, remediation: null, escalation }
}

function chainFailure(err: unknown): string {
  const record = err instanceof Error ? /^record (\d+):/.exec(err.message)?.[1] : undefined
  return record === undefined
    ? "memory-integrity ledger fails full-chain verification"
    : `memory-integrity ledger fails full-chain verification at record ${record}`
}

function assess(ctx: CheckContext, env: Readonly<Record<string, string | undefined>>): CheckOutcome {
  const findings: Finding[] = []
  if ((env["NOMARK_MEMORY_KEY"] ?? "") !== "" || (env["NOMARK_MEMORY_LEDGER"] ?? "") !== "") {
    findings.push(
      finding(
        "memory-ledger-env-override",
        "high",
        "a memory-integrity environment override is set",
        "NOMARK_MEMORY_KEY or NOMARK_MEMORY_LEDGER is set, so the verifier reads a different key or ledger than the writer; unset it"
      )
    )
  }

  if (existsSync(rotationJournalPath(ctx.root))) {
    findings.push(
      finding(
        "memory-key-rotation-interrupted",
        "high",
        "a memory-integrity key rotation was started and not finished",
        "if you started a rotation, run 'nomark-secure defend rotate memory-key --resume'; if you did not start one, treat the private directory as tampered with"
      )
    )
  }

  const path = memoryLedgerPath(ctx.root)
  if (unreadable(path) || unreadable(memoryKeyPath(ctx.root))) {
    findings.push(
      finding(
        "memory-ledger-not-regular",
        "critical",
        "the memory-integrity ledger or its key is a link, a special file or too large to read",
        "the ledger was not read, so memory is not verified; put the regular file back, and if you did not change it treat the private directory as tampered with"
      )
    )
    return {
      check: "ledger-integrity",
      ran: true,
      findings,
      skipped: "partial: the memory-integrity ledger was not read",
      unjudged: ["memory-ledger-chain", "memory-ledger-rollback", "memory-ledger-key-missing"],
    }
  }
  const anchor = ctx.state.memory_ledger_anchor
  if (!existsSync(path)) {
    // With no ledger the load-time verifier checks nothing, so removing it is the whole rollback.
    if (anchor !== null && anchor.count > 0) {
      findings.push(
        finding(
          "memory-ledger-rollback",
          "critical",
          `memory-integrity ledger is missing; the anchor last seen had ${anchor.count} record(s)`,
          "the ledger last seen is gone, so memory is no longer verified at load; investigate before trusting memory"
        )
      )
    }
    return { check: "ledger-integrity", ran: true, findings, skipped: null }
  }

  const key = readMemoryKey(ctx.root)
  if (key === null) {
    findings.push(
      finding(
        "memory-ledger-key-missing",
        "critical",
        "memory-integrity ledger exists but its key is missing",
        "the ledger cannot be verified without its key; restore the key, or retire the ledger and re-attest memory"
      )
    )
  }

  let records: readonly MemoryLedgerRecord[] | null = null
  try {
    records = readMemoryLedger(path)
    if (key !== null) verifyMemoryChain(records, key)
  } catch (err) {
    findings.push(
      finding("memory-ledger-chain", "critical", chainFailure(err), "full-chain verification fails; re-attesting the ledger is an owner decision")
    )
  }

  if (anchor !== null && records !== null) {
    if (records.length < anchor.count || (anchor.count > 0 && records[anchor.count - 1]?.hash !== anchor.head)) {
      findings.push(
        finding(
          "memory-ledger-rollback",
          "critical",
          `memory-integrity ledger has ${records.length} record(s); the anchor last seen had ${anchor.count}`,
          "the ledger is shorter than, or differs from, the one last seen; investigate before trusting memory"
        )
      )
    }
  }

  return { check: "ledger-integrity", ran: true, findings, skipped: null }
}

export function checkLedgerIntegrity(
  ctx: CheckContext,
  env: Readonly<Record<string, string | undefined>> = process.env
): CheckOutcome {
  try {
    return assess(ctx, env)
  } catch (err) {
    return { check: "ledger-integrity", ran: false, findings: [], skipped: `internal error: ${err instanceof Error ? err.name : "unknown"}` }
  }
}

export function currentMemoryLedgerAnchor(root: string, now: Date): MemoryLedgerAnchor | null {
  try {
    const path = memoryLedgerPath(root)
    const key = readMemoryKey(root)
    if (key === null || !existsSync(path)) return null
    const records = readMemoryLedger(path)
    verifyMemoryChain(records, key)
    const head = records[records.length - 1]
    return head === undefined ? null : { count: records.length, head: head.hash, ts: now.toISOString() }
  } catch {
    return null
  }
}
