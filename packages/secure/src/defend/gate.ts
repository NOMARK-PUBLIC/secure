// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// The remediation gate: every intent passes through decide before a worker runs.
//
// Intent: map each intent to run, plan, ask or refuse from a disposition table fixed in
// code, and record the owner's approve or deny for a key rotation as a ledger record
// bound to a digest of what the intent would touch.
// Failure Mode: decide never throws; any error inside it is a refusal ("gate error").
// recordOwnerVerdict refuses an agent caller or a non-interactive terminal and writes
// nothing; corrupt state, a held lock or a broken ledger propagate as errors.
// Validation: pnpm exec vitest run src/defend/__tests__/gate.test.ts, including one
// "anti-weakening:" test per action class.
// Trust Boundary: state.json and the ledger are untrusted input. Targets are resolved
// inside the estate without following a symbolic link; ledger fields that are not the
// expected strings are ignored. An approval is a record in an UNKEYED ledger, so anything
// that can write the estate can forge one, and that same party could replace the key file
// directly. The gate keeps the defender itself from acting unattended; it is not an
// authorisation boundary against a local adversary. The agent check reads environment
// variables an agent could unset, and the terminal requirement only raises the bar;
// neither is a sandbox.
// Invariants: the dispositions cannot be configured: no policy file, no option loosens
// them. observe always runs; local-harden runs only with --apply; rotate-local-key runs
// only with --apply and an unconsumed owner approval for the current digest, and is refused
// while the state reports the same key tracked by git and not verified closed. An approval
// is single-use: once consumed it no longer counts. A deny refuses the one waiting intent it
// was given for and ends every approval standing for it; the record stays in the ledger for
// audit and refuses nothing later, so a later run that still sees the weakness asks again.
// No remediation runs for a weakness that no check reported in this run, or whose stored
// record no longer matches its id.

import { canonicalize, sha256Hex } from "../dlp/attest/hash.js"
import { callerFromEnv } from "../governance/approvals.js"
import { assetKeyFor, loadState, saveState, transitionIntent, weaknessId, withStateLock } from "./graph.js"
import { appendLedger, readLedger } from "./ledger.js"
import { exposedKeyAssets } from "./planner.js"
import { ScopeError, resolveInside } from "./scope.js"
import { MAX_REMEDIATION_ATTEMPTS } from "./types.js"
import type { ActionClass, DefendState, GateDecision, Intent, IntentAction, LedgerRecord } from "./types.js"

export const ACTION_CLASS: Readonly<Record<IntentAction, ActionClass>> = Object.freeze({
  inventory: "observe",
  assess: "observe",
  retest: "observe",
  "fs-harden": "local-harden",
  "rotate-memory-key": "rotate-local-key",
})

export type GateContext = {
  readonly root: string
  readonly apply: boolean
  readonly state: DefendState
  readonly ledger: readonly LedgerRecord[]
  /** The weakness ids a check reported in this run. The state file alone confirms nothing. */
  readonly confirmed: ReadonlySet<string>
}

export type ApprovalStatus = "approved" | "none"

export type OwnerVerdict = "approve" | "deny"

export function intentTargets(intent: Intent, state: DefendState): readonly string[] {
  const keys = intent.asset_ids.map((id) => {
    const key = assetKeyFor(state, id)
    if (key === null) throw new ScopeError("unknown asset")
    return key
  })
  return [...new Set(keys)].sort()
}

export function intentDigest(intent: Intent, state: DefendState): string {
  return sha256Hex(
    canonicalize({
      v: 1,
      id: intent.id,
      action: intent.action,
      check: intent.check,
      weakness_id: intent.weakness_id,
      targets: intentTargets(intent, state),
    }),
  )
}

/** A deny ends any approval before it and is otherwise only an audit record: it refuses nothing later. */
export function approvalStatus(intent: Intent, ctx: Pick<GateContext, "state" | "ledger">): ApprovalStatus {
  const digest = intentDigest(intent, ctx.state)
  let status: ApprovalStatus = "none"
  for (const record of ctx.ledger as readonly unknown[]) {
    if (typeof record !== "object" || record === null) continue
    const { type, subject, data } = record as { readonly type?: unknown; readonly subject?: unknown; readonly data?: unknown }
    if (subject !== intent.id || typeof data !== "object" || data === null) continue
    const { verdict, digest: bound } = data as { readonly verdict?: unknown; readonly digest?: unknown }
    if (bound !== digest) continue
    if (type === "approval" && verdict === "approve") status = "approved"
    else if ((type === "approval" && verdict === "deny") || type === "approval-consumed") status = "none"
  }
  return status
}

/** For display: whether an owner approval stands for this intent. Never throws. */
export function hasStandingApproval(intent: Intent, state: DefendState, ledger: readonly LedgerRecord[]): boolean {
  try {
    return approvalStatus(intent, { state, ledger }) === "approved"
  } catch {
    return false
  }
}

function sameIds(a: readonly string[], b: readonly string[]): boolean {
  const x = [...a].sort()
  const y = [...b].sort()
  return x.length === y.length && x.every((id, i) => id === y[i])
}

function refuse(reason: string): GateDecision {
  return { outcome: "refuse", reason }
}

function decideUnsafe(intent: Intent, ctx: GateContext): GateDecision {
  if (!Object.hasOwn(ACTION_CLASS, intent.action)) return refuse("unknown action")
  const cls = ACTION_CLASS[intent.action]
  if (cls === "observe") return { outcome: "run", reason: "observe: reads the estate or writes only the defender's own state" }

  const weakness = ctx.state.weaknesses.find((w) => w.id === intent.weakness_id)
  if (intent.weakness_id === null || weakness === undefined || weakness.state !== "open") return refuse("weakness not open")
  // An id names a check, a rule and a set of assets: a record that says otherwise was edited after the check wrote it.
  if (!ctx.confirmed.has(weakness.id) || weaknessId(weakness.check, weakness.rule, weakness.asset_ids) !== weakness.id) {
    return refuse("weakness not confirmed by this run")
  }
  if (weakness.remediation !== intent.action) return refuse("remediation mismatch")
  if (weakness.attempts >= MAX_REMEDIATION_ATTEMPTS) return refuse("attempts spent")
  if (!sameIds(weakness.asset_ids, intent.asset_ids)) return refuse("target mismatch")

  try {
    const targets = intentTargets(intent, ctx.state)
    if (targets.length === 0) return refuse("no targets")
    for (const key of targets) resolveInside(ctx.root, key, { mustExist: true })
  } catch (err) {
    if (err instanceof ScopeError) return refuse("target outside the estate: " + err.message)
    throw err
  }

  if (cls === "local-harden") {
    return ctx.apply ? { outcome: "run", reason: "local hardening inside the estate" } : { outcome: "plan", reason: "would harden with --apply" }
  }
  // Defence in depth behind the planner: a scheduled rotation of a leaked key re-signs under it and keeps it.
  const exposed = exposedKeyAssets(ctx.state.weaknesses)
  if (intent.asset_ids.some((id) => exposed.has(id))) return refuse("the key is reported as tracked by git")
  if (approvalStatus(intent, ctx) === "none") return { outcome: "ask", reason: "owner approval required" }
  return ctx.apply ? { outcome: "run", reason: "approved by owner" } : { outcome: "plan", reason: "approved; would rotate with --apply" }
}

export function decide(intent: Intent, ctx: GateContext): GateDecision {
  try {
    return decideUnsafe(intent, ctx)
  } catch {
    return refuse("gate error")
  }
}

export function recordOwnerVerdict(
  root: string,
  intentId: string,
  verdict: OwnerVerdict,
  deps: { readonly env: Readonly<Record<string, string | undefined>>; readonly isTTY: boolean; readonly now: Date },
): { readonly ok: boolean; readonly reason: string } {
  if (callerFromEnv(deps.env) === "agent") return { ok: false, reason: "refused: an agent cannot decide on its own action" }
  if (!deps.isTTY) return { ok: false, reason: "refused: an owner decision needs an interactive terminal" }
  return withStateLock(root, () => {
    const state = loadState(root)
    const intent = state.intents.find((i) => i.id === intentId)
    if (intent === undefined) return { ok: false, reason: "unknown intent" }
    if (intent.state !== "awaiting_approval") return { ok: false, reason: "intent is not awaiting approval" }
    // Ended before the deny is written: voidApprovals counts a later verdict as ending an approval already.
    if (verdict === "deny") voidApprovals(root, intent.id, readLedger(root), deps.now)
    appendLedger(root, {
      type: "approval",
      subject: intent.id,
      data: { verdict, digest: intentDigest(intent, state) },
      ts: deps.now.toISOString(),
    })
    if (verdict === "approve") return { ok: true, reason: "approved" }
    saveState(root, transitionIntent(state, intent.id, "awaiting_approval", "refused", "denied by owner"))
    return { ok: true, reason: "denied" }
  })
}

/**
 * Ends every approval still standing for this intent id, whatever it was bound to. An
 * approval must not outlive the intent it was given for, and this works when the binding can
 * no longer be recomputed (the target left the inventory). Returns how many were ended.
 */
export function voidApprovals(root: string, intentId: string, ledger: readonly LedgerRecord[], now: Date): number {
  const standing = new Set<string>()
  for (const record of ledger) {
    const digest = record.data["digest"]
    if (record.subject !== intentId || typeof digest !== "string") continue
    if (record.type === "approval" && record.data["verdict"] === "approve") standing.add(digest)
    else if (record.type === "approval" || record.type === "approval-consumed") standing.delete(digest)
  }
  for (const digest of standing) {
    appendLedger(root, { type: "approval-consumed", subject: intentId, data: { digest }, ts: now.toISOString() })
  }
  return standing.size
}

export function consumeApproval(root: string, intent: Intent, state: DefendState, now: Date): LedgerRecord {
  return appendLedger(root, {
    type: "approval-consumed",
    subject: intent.id,
    data: { digest: intentDigest(intent, state) },
    ts: now.toISOString(),
  })
}
