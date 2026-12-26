// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// The defender's run loop: plan, gate, work, write back, retest, until nothing is left to do.
//
// Intent: one run lists the estate, assesses it, applies the remediations the gate lets
// through and retests each one, then stops with a typed reason. It is the loop of an
// autonomous attack agent with the verb inverted: nothing but the planner creates an intent,
// each worker does one, and a weakness closes on a retest, never on a worker's word.
// Failure Mode: a held lock, a state file that fails validation, a decision ledger that does
// not verify, and a defender file or directory that is a link or not a regular file each stop
// the run before anything is done, by throwing. A worker that throws fails its intent and the
// run goes on. A check that could not look, in whole or in part, is listed in the report as
// skipped and kept in the state; it is never counted as clean, and a run with one never ends
// goals_met. The loop is bounded by rounds and by estate changes, and ends early when a round
// runs no worker.
// Validation: pnpm exec vitest run src/defend/__tests__/engine.test.ts.
// Trust Boundary: the state file is a cache that anything able to write the estate can edit,
// so every run lists and assesses again before it remediates. A remediation is planned, and
// let through the gate, only for a weakness a check reported in this run; one that is only
// in the stored state is escalated for the owner and nothing is done about it.
// Invariants: without apply nothing in the estate changes; only the defender's own files
// under .nomark/private/defend are written, and the patch plan follows the latest audit that
// was read (one that lists nothing removes it). The loop only ever runs a scheduled rotation,
// so it never runs one for a key the state reports as tracked by git. An approval is consumed
// before the worker it allows runs, and ended when its intent is refused or withdrawn, so it
// never outlives the intent it was given for. Every decision that changes something (a
// remediation runs, is refused, is withdrawn or starts waiting), every remediation result and
// every retest verdict is appended to the decision ledger. Nothing outside the estate is touched and no network
// call is made.

import { MAX_ADVISORIES, readAudit } from "./checks/advisories.js"
import type { ParsedAdvisory } from "./checks/advisories.js"
import { runCheck } from "./checks/index.js"
import type { CheckDeps } from "./checks/index.js"
import { currentMemoryLedgerAnchor } from "./checks/ledger-integrity.js"
import { discoverEstate } from "./discover.js"
import { DefendFileError } from "./files.js"
import { ACTION_CLASS, consumeApproval, decide, voidApprovals } from "./gate.js"
import {
  addIntents,
  applyCheckOutcome,
  emptyState,
  loadState,
  prepareRun,
  reportedIds,
  saveState,
  setMemoryLedgerAnchor,
  setNotAssessed,
  setWeakness,
  transitionIntent,
  upsertAssets,
  withStateLock,
} from "./graph.js"
import { DefendLedgerError, appendLedger, readLedger, verifyLedger } from "./ledger.js"
import { goalsMet, planRound } from "./planner.js"
import { hardenPaths } from "./remediate/fs-harden.js"
import type { HardenTarget } from "./remediate/fs-harden.js"
import { buildPatchPlan, removePatchPlan, writePatchPlan } from "./remediate/patch-plan.js"
import { rotateMemoryKey } from "./remediate/rotate-key.js"
import { applyRetest, retestWeakness } from "./retest.js"
import { DEFAULT_MAX_KEY_AGE_DAYS, LIVE_INTENT_STATES } from "./types.js"
import type {
  CheckContext,
  CheckId,
  DefendState,
  GateOutcome,
  Intent,
  LedgerEvent,
  LedgerRecord,
  RunReport,
  TerminalReason,
  Weakness,
  WorkerResult,
} from "./types.js"

export const DEFAULT_MAX_ROUNDS = 12
export const DEFAULT_MAX_CHANGES = 20

export type DefenderOptions = {
  readonly root: string
  /** false: plan only. Nothing in the estate is changed. */
  readonly apply: boolean
  readonly advisoriesPath?: string | null
  readonly now?: () => Date
  readonly maxRounds?: number
  readonly maxChanges?: number
  readonly maxKeyAgeDays?: number
  readonly platform?: string
  readonly env?: Readonly<Record<string, string | undefined>>
}

type Run = {
  readonly root: string
  readonly apply: boolean
  readonly advisoriesPath: string | null
  readonly now: () => Date
  readonly maxChanges: number
  readonly maxKeyAgeDays: number
  readonly deps: CheckDeps
  state: DefendState
  inventoried: boolean
  readonly assessed: Set<CheckId>
  readonly retested: Set<string>
  /** The weakness ids a check reported in this run: the only ones a remediation may act on. */
  readonly confirmed: Set<string>
  readonly skipped: Map<CheckId, string>
  /** What the gate said about each intent in the latest round. */
  readonly last: Map<string, GateOutcome>
  changes: number
  budgetHit: boolean
}

function oneLine(text: string): string {
  return text.replace(/[\r\n]+/g, " ").slice(0, 200)
}

function failed(detail: string): WorkerResult {
  return { ok: false, changed: 0, detail }
}

function record(run: Run, event: LedgerEvent): void {
  appendLedger(run.root, { ...event, ts: run.now().toISOString() })
}

function verifiedLedger(root: string): readonly LedgerRecord[] {
  const records = readLedger(root)
  verifyLedger(records)
  return records
}

function checkContext(run: Run): CheckContext {
  return { root: run.root, state: run.state, now: run.now(), maxKeyAgeDays: run.maxKeyAgeDays, advisoriesPath: run.advisoriesPath }
}

function weaknessOf(run: Run, intent: Intent): Weakness | undefined {
  return run.state.weaknesses.find((w) => w.id === intent.weakness_id)
}

function isRemediation(intent: Intent): boolean {
  return ACTION_CLASS[intent.action] !== "observe"
}

// ── Workers: each does one intent ──

function inventory(run: Run): WorkerResult {
  const found = discoverEstate(run.root)
  run.state = upsertAssets(run.state, found, run.now().toISOString())
  run.inventoried = true
  return { ok: true, changed: 0, detail: `${found.length} asset(s) listed` }
}

/** The plan follows the latest audit that was read: one that lists nothing leaves no plan behind. */
function writeAdvisoryPlan(run: Run, advisories: readonly ParsedAdvisory[]): void {
  const listed = advisories.slice(0, MAX_ADVISORIES)
  if (listed.length > 0) writePatchPlan(run.root, buildPatchPlan(listed, run.now()))
  else removePatchPlan(run.root)
}

function assess(run: Run, intent: Intent): WorkerResult {
  const id = intent.check
  if (id === null) return failed("assess intent names no check")
  // Assessed even when it could not look: the planner must not ask for it again in this run.
  run.assessed.add(id)
  // The audit file is read once: the findings and the patch plan describe the same bytes.
  const audit = id === "advisories" ? readAudit(run.advisoriesPath) : undefined
  const outcome = runCheck(id, checkContext(run), audit === undefined ? run.deps : { ...run.deps, audit })
  if (outcome.ran) for (const reported of reportedIds(run.state, outcome)) run.confirmed.add(reported)
  run.state = applyCheckOutcome(run.state, outcome, run.now().toISOString())
  if (!outcome.ran || outcome.skipped !== null) run.skipped.set(id, oneLine(outcome.skipped ?? "check did not run"))
  if (!outcome.ran) return failed(oneLine(`did not run: ${outcome.skipped ?? "no reason given"}`))
  // The anchor only moves forward on a clean look, so a rollback cannot become the new normal.
  if (id === "ledger-integrity" && outcome.findings.length === 0 && outcome.skipped === null) {
    run.state = setMemoryLedgerAnchor(run.state, currentMemoryLedgerAnchor(run.root, run.now()))
  }
  if (audit?.advisories != null) writeAdvisoryPlan(run, audit.advisories)
  return { ok: true, changed: 0, detail: `${outcome.findings.length} finding(s)${outcome.skipped === null ? "" : "; partial"}` }
}

function retest(run: Run, intent: Intent): WorkerResult {
  const weakness = weaknessOf(run, intent)
  if (weakness === undefined || weakness.state !== "remediated") return failed("nothing to retest")
  run.retested.add(weakness.id)
  // The checks read stat facts from the inventory, so the estate is listed again first.
  run.state = upsertAssets(run.state, discoverEstate(run.root), run.now().toISOString())
  const { verdict, reason } = retestWeakness(weakness, checkContext(run), (id, ctx) => runCheck(id, ctx, run.deps))
  if (verdict === "reproduced") run.confirmed.add(weakness.id)
  run.state = applyRetest(run.state, weakness.id, verdict)
  record(run, { type: "retest", subject: weakness.id, data: { verdict, reason: oneLine(reason) } })
  return { ok: verdict !== "inconclusive", changed: 0, detail: oneLine(`${verdict}: ${reason}`) }
}

function harden(run: Run, intent: Intent): WorkerResult {
  const targets: HardenTarget[] = []
  for (const id of intent.asset_ids) {
    const asset = run.state.assets.find((a) => a.id === id)
    if (asset === undefined) return failed("a target is not in the inventory")
    targets.push({ path: asset.key, kind: asset.kind === "state-dir" ? "dir" : "file" })
  }
  return hardenPaths(run.root, targets, run.deps.platform)
}

function rotate(run: Run, intent: Intent): WorkerResult {
  // Consumed first: a crash during the rotation must not leave an approval that works twice.
  consumeApproval(run.root, intent, run.state, run.now())
  const result = rotateMemoryKey(run.root, { mode: "scheduled", now: run.now(), env: run.deps.env })
  record(run, {
    type: "rotation",
    subject: intent.id,
    data: {
      mode: result.mode,
      ok: result.ok,
      carried: result.carried,
      interlopers: result.interlopers,
      drifted: result.drifted,
      old_head: result.old_head,
      new_head: result.new_head,
    },
  })
  if (result.ok) run.state = setMemoryLedgerAnchor(run.state, currentMemoryLedgerAnchor(run.root, run.now()))
  return { ok: result.ok, changed: result.ok ? 1 : 0, detail: oneLine(result.detail) }
}

function work(run: Run, intent: Intent): WorkerResult {
  try {
    switch (intent.action) {
      case "inventory":
        return inventory(run)
      case "assess":
        return assess(run, intent)
      case "retest":
        return retest(run, intent)
      case "fs-harden":
        return harden(run, intent)
      case "rotate-memory-key":
        return rotate(run, intent)
    }
  } catch (err) {
    // A decision ledger or defender directory that stopped being usable mid-run stops the run; anything else fails this intent only.
    if (err instanceof DefendLedgerError || err instanceof DefendFileError) throw err
    return failed(`worker threw: ${err instanceof Error ? err.name : "unknown"}`)
  }
}

// ── One intent through the gate ──

/** A remediation intent stops here. Any approval it held ends with it, and the decision is recorded. */
function refuseIntent(run: Run, intent: Intent, reason: string): void {
  if (ACTION_CLASS[intent.action] === "rotate-local-key") voidApprovals(run.root, intent.id, verifiedLedger(run.root), run.now())
  run.state = transitionIntent(run.state, intent.id, intent.state, "refused", reason)
  if (isRemediation(intent)) {
    record(run, { type: "gate-decision", subject: intent.id, data: { action: intent.action, outcome: "refuse", reason: oneLine(reason) } })
  }
}

/** Returns true when a worker ran. */
function handle(run: Run, id: string): boolean {
  const intent = run.state.intents.find((i) => i.id === id)
  if (intent === undefined || !LIVE_INTENT_STATES.includes(intent.state)) return false
  const remediation = isRemediation(intent)
  if (remediation && run.changes >= run.maxChanges) {
    run.budgetHit = true
    return false
  }
  const ledger = ACTION_CLASS[intent.action] === "rotate-local-key" ? verifiedLedger(run.root) : []
  const decision = decide(intent, { root: run.root, apply: run.apply, state: run.state, ledger, confirmed: run.confirmed })
  run.last.set(id, decision.outcome)
  if (decision.outcome === "refuse") {
    refuseIntent(run, intent, decision.reason)
    // The weakness leaves "open", so the planner does not ask for the same refused work again this run.
    if (remediation && weaknessOf(run, intent) !== undefined && intent.weakness_id !== null) {
      run.state = setWeakness(run.state, intent.weakness_id, { state: "escalated", escalation: `gate refused: ${decision.reason}` })
    }
    return false
  }
  const decided: LedgerEvent = {
    type: "gate-decision",
    subject: id,
    data: { action: intent.action, outcome: decision.outcome, reason: oneLine(decision.reason) },
  }

  if (decision.outcome === "plan") return false
  if (decision.outcome === "ask") {
    if (intent.state === "open") {
      run.state = transitionIntent(run.state, id, "open", "awaiting_approval", decision.reason)
      record(run, decided)
    }
    return false
  }

  run.state = transitionIntent(run.state, id, intent.state, "running")
  saveState(run.root, run.state)
  if (remediation) record(run, decided)
  const result = work(run, { ...intent, state: "running" })
  if (remediation) {
    // The worker's word closes nothing: the weakness now waits for its retest.
    const weakness = weaknessOf(run, intent)
    if (weakness !== undefined) run.state = setWeakness(run.state, weakness.id, { state: "remediated", attempts: weakness.attempts + 1 })
    record(run, {
      type: "worker-result",
      subject: id,
      data: { action: intent.action, ok: result.ok, changed: result.changed, detail: oneLine(result.detail) },
    })
  }
  run.changes += result.changed
  run.state = transitionIntent(run.state, id, "running", result.ok ? "applied" : "failed", oneLine(result.detail))
  saveState(run.root, run.state)
  return true
}

function withdraw(run: Run, id: string, reason: string): void {
  const intent = run.state.intents.find((i) => i.id === id)
  if (intent === undefined || !LIVE_INTENT_STATES.includes(intent.state)) return
  refuseIntent(run, intent, reason)
}

function terminalOf(run: Run): TerminalReason {
  if (run.budgetHit) return "budget_changes"
  const outcomes = [...run.last.values()]
  if (outcomes.includes("plan")) return "plan_only"
  if (outcomes.includes("ask")) return "awaiting_approval"
  // A check that could not look leaves the goals unproven, whatever the weaknesses say.
  return goalsMet(run.state) && run.skipped.size === 0 ? "goals_met" : "quiescent"
}

export function runDefender(options: DefenderOptions): RunReport {
  const run: Run = {
    root: options.root,
    apply: options.apply,
    advisoriesPath: options.advisoriesPath ?? null,
    now: options.now ?? ((): Date => new Date()),
    maxChanges: options.maxChanges ?? DEFAULT_MAX_CHANGES,
    maxKeyAgeDays: options.maxKeyAgeDays ?? DEFAULT_MAX_KEY_AGE_DAYS,
    deps: { platform: options.platform ?? process.platform, env: options.env ?? process.env },
    state: emptyState(),
    inventoried: false,
    assessed: new Set(),
    retested: new Set(),
    confirmed: new Set(),
    skipped: new Map(),
    last: new Map(),
    changes: 0,
    budgetHit: false,
  }
  const maxRounds = options.maxRounds ?? DEFAULT_MAX_ROUNDS

  return withStateLock(run.root, () => {
    verifiedLedger(run.root)
    run.state = prepareRun(loadState(run.root))
    let rounds = 0
    let terminal: TerminalReason | null = null
    for (;;) {
      const plan = planRound(run.state, {
        round: rounds + 1,
        inventoried: run.inventoried,
        assessed: run.assessed,
        retested: run.retested,
        confirmed: run.confirmed,
        advisoriesPath: run.advisoriesPath,
      })
      for (const w of plan.withdraw) withdraw(run, w.intent_id, w.reason)
      for (const e of plan.escalate) run.state = setWeakness(run.state, e.weakness_id, { state: "escalated", escalation: e.reason })
      const ids = [...plan.intents.map((i) => i.id), ...plan.resume]
      if (ids.length === 0) break
      if (rounds === maxRounds) {
        terminal = "budget_rounds"
        break
      }
      rounds++
      run.state = addIntents(run.state, plan.intents)
      run.last.clear()
      let ran = false
      for (const id of ids) ran = handle(run, id) || ran
      saveState(run.root, run.state)
      if (!ran) break
    }
    const skipped = [...run.skipped].map(([check, reason]) => ({ check, reason }))
    run.state = setNotAssessed(run.state, skipped)
    saveState(run.root, run.state)
    return {
      terminal: terminal ?? terminalOf(run),
      rounds,
      changes: run.changes,
      applied: run.apply,
      assets: run.state.assets.length,
      weaknesses: run.state.weaknesses,
      pending: run.state.intents.filter((i) => LIVE_INTENT_STATES.includes(i.state)),
      skipped,
    }
  })
}
