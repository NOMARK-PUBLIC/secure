// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// F-074 SEC-US-011 — DLP enforcement at the P1 persistence boundaries
// (transcript / thinking / relay). Mirrors `redact/index.ts#redactForBoundary`'s
// fail-open contract exactly: a classification or enforcement fault must never
// block the caller's write. A DLP "block" verdict is, at these boundaries,
// ALSO not permitted to stop the write outright (fail-open) — it is
// substituted with a loud placeholder and reported on stderr instead, so a
// background persistence writer can never be turned into an outage vector.
// The underlying verdict is still attested via the SEC-US-012 chain either way.

import { join } from "node:path"
import { defaultFlowPolicy, enforceFlow } from "../flow/enforce.js"
import type { FlowAction } from "../flow/enforce.js"
import type { CompiledPolicy } from "../policy/types.js"

export type DlpBoundaryOptions = {
  /** repo root; defaults to CLAUDE_PROJECT_DIR then cwd */
  readonly projectDir?: string
  /** override the constitutional default policy (mainly for tests) */
  readonly policy?: CompiledPolicy
}

export type DlpBoundaryResult = {
  readonly output: string
  readonly allowed: boolean
  readonly action: FlowAction
  readonly logged: boolean
  readonly error?: string
}

export function dlpLedgerPath(projectDir?: string): string {
  const root = projectDir || process.env.CLAUDE_PROJECT_DIR || process.cwd()
  return join(root, ".nomark", "metrics", "dlp-verdicts.jsonl")
}

/**
 * Fail-open, loud DLP enforcement at a persistence boundary: classify `text`,
 * resolve the constitutional flow matrix for `boundary`, apply the resolved
 * transform, and persist a content-free verdict event to the DLP ledger.
 * Always returns text safe to write — never throws.
 */
export function dlpForBoundary(
  text: unknown,
  boundary: string,
  opts?: DlpBoundaryOptions,
): DlpBoundaryResult {
  const input = typeof text === "string" ? text : String(text ?? "")
  try {
    const policy = opts?.policy ?? defaultFlowPolicy()
    const ledgerPath = dlpLedgerPath(opts?.projectDir)
    const result = enforceFlow(input, boundary, policy, { ledgerPath })

    if (result.output !== null) {
      return {
        output: result.output,
        allowed: result.allowed,
        action: result.action,
        logged: result.events.length > 0,
      }
    }

    // Blocked: fail-open at persistence boundaries — substitute a loud
    // placeholder rather than let a block verdict stop the write.
    const blockedClasses = [...new Set(result.decisions.filter((d) => d.verdict === "block").map((d) => d.class))]
    try {
      process.stderr.write(
        `[secure/dlp] BLOCK verdict at boundary "${boundary}" for class(es) ${blockedClasses.join(", ")} — write proceeding fail-open with placeholder\n`,
      )
    } catch {
      /* stderr unavailable — swallow */
    }
    return {
      output: `[DLP-BLOCKED:${blockedClasses.join(",")}]`,
      allowed: false,
      action: result.action,
      logged: result.events.length > 0,
    }
  } catch (err) {
    const message = (err as Error).message
    try {
      process.stderr.write(`[secure/dlp] boundary enforcement failed at "${boundary}": ${message}\n`)
    } catch {
      /* stderr unavailable — swallow */
    }
    return { output: input, allowed: true, action: "pass", logged: false, error: message }
  }
}
