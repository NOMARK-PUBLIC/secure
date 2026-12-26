// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// The planner: nothing else creates an intent.
//
// Intent: turn the state and what this run has already done into the next round's work:
// new intents, live intents to send through the gate again, weaknesses to escalate and
// stale intents to withdraw.
// Failure Mode: none at runtime; a wrong plan is caught by the gate, which still decides
// whether each intent may run. A key rotation is never planned while any ledger-integrity
// weakness is unverified, so a broken history is not carried under a new key, nor while a
// key-tracked-by-git weakness on the same key is unverified: a scheduled rotation re-signs
// under a leaked key and keeps it, so the owner is sent to the exposure rotation. An open
// weakness that no check reported in this run is escalated, never remediated: the state
// file is a cache and proves nothing on its own.
// Validation: pnpm exec vitest run src/defend/__tests__/planner.test.ts
// Invariants: pure and deterministic, no I/O, no clock, inputs never mutated. Applied in the
// order withdraw, escalate, add, gate: no new intent repeats a live id left after this plan's
// withdrawals, no id appears twice, and a weakness escalated here counts as not "open".

import { intentId } from "./graph.js"
import { CHECK_IDS, LIVE_INTENT_STATES, MAX_REMEDIATION_ATTEMPTS, SEVERITY_ORDER } from "./types.js"
import type { CheckId, DefendState, Intent, IntentAction, Weakness, WeaknessState } from "./types.js"

export type RunFacts = {
  readonly round: number
  readonly inventoried: boolean
  readonly assessed: ReadonlySet<CheckId>
  readonly retested: ReadonlySet<string>
  /** The weakness ids a check reported in this run. */
  readonly confirmed: ReadonlySet<string>
  readonly advisoriesPath: string | null
}

export type Plan = {
  readonly intents: readonly Intent[]
  readonly resume: readonly string[]
  readonly escalate: readonly { readonly weakness_id: string; readonly reason: string }[]
  readonly withdraw: readonly { readonly intent_id: string; readonly reason: string }[]
}

type Escalation = Plan["escalate"][number]
type Stage = { readonly intents: Intent[]; readonly resume: string[] }

const OBSERVE: readonly IntentAction[] = ["inventory", "assess", "retest"]
const ROTATION_BLOCKED = "memory ledger integrity must be resolved before the key is rotated"
const UNCONFIRMED = "no check reported this weakness in this run, so nothing is done on the stored record alone"
const KEY_EXPOSED =
  "the key is reported as tracked by git; remove it from git, then run 'nomark-secure defend rotate memory-key --exposure'"

function isLive(i: Intent): boolean {
  return LIVE_INTENT_STATES.includes(i.state)
}

/** The assets of every key the state reports as tracked by git and not verified closed. */
export function exposedKeyAssets(weaknesses: readonly Weakness[]): ReadonlySet<string> {
  const exposed = new Set<string>()
  for (const w of weaknesses) {
    if (w.check === "key-hygiene" && w.rule === "key-tracked-by-git" && w.state !== "verified") for (const id of w.asset_ids) exposed.add(id)
  }
  return exposed
}

function stageFor(live: ReadonlySet<string>, round: number): Stage & { readonly add: (action: IntentAction, check: CheckId | null, w: Weakness | null) => void } {
  const intents: Intent[] = []
  const resume: string[] = []
  const seen = new Set<string>()
  const add = (action: IntentAction, check: CheckId | null, w: Weakness | null): void => {
    const asset_ids = w === null ? [] : w.asset_ids
    const id = intentId(action, check, w === null ? null : w.id, asset_ids)
    if (seen.has(id)) return
    seen.add(id)
    if (live.has(id)) resume.push(id)
    else intents.push({ id, action, check, weakness_id: w === null ? null : w.id, asset_ids, state: "open", round, detail: null })
  }
  return { intents, resume, add }
}

function fired(stage: Stage): boolean {
  return stage.intents.length > 0 || stage.resume.length > 0
}

function withdrawals(intents: readonly Intent[], reason: (i: Intent) => string | null): Plan["withdraw"] {
  const byId = new Map<string, string>()
  for (const i of intents) {
    const r = reason(i)
    if (r !== null && !byId.has(i.id)) byId.set(i.id, r)
  }
  return [...byId.keys()].sort().map((intent_id) => ({ intent_id, reason: byId.get(intent_id) ?? "" }))
}

function severityThenId(a: Weakness, b: Weakness): number {
  const bySeverity = SEVERITY_ORDER.indexOf(b.severity) - SEVERITY_ORDER.indexOf(a.severity)
  return bySeverity !== 0 ? bySeverity : a.id < b.id ? -1 : a.id > b.id ? 1 : 0
}

function escalationFor(w: Weakness, ledgerUnresolved: boolean, exposed: ReadonlySet<string>, confirmed: boolean): string | null {
  if (!confirmed) return UNCONFIRMED
  if (w.remediation === null) return "no remediation exists"
  if (w.attempts >= MAX_REMEDIATION_ATTEMPTS) return "remediation attempts spent"
  if (w.remediation === "rotate-memory-key" && w.asset_ids.some((id) => exposed.has(id))) return KEY_EXPOSED
  if (w.remediation === "rotate-memory-key" && ledgerUnresolved) return ROTATION_BLOCKED
  return null
}

export function planRound(state: DefendState, facts: RunFacts): Plan {
  const live = state.intents.filter(isLive)

  if (!facts.inventoried) {
    const withdraw = withdrawals(live, (i) => (OBSERVE.includes(i.action) ? "superseded by a new run" : null))
    const gone = new Set(withdraw.map((w) => w.intent_id))
    const stage = stageFor(new Set(live.filter((i) => !gone.has(i.id)).map((i) => i.id)), facts.round)
    stage.add("inventory", null, null)
    return { intents: stage.intents, resume: stage.resume, escalate: [], withdraw }
  }

  const liveIds = new Set(live.map((i) => i.id))
  const assess = stageFor(liveIds, facts.round)
  for (const check of CHECK_IDS) {
    if (facts.assessed.has(check) || (check === "advisories" && facts.advisoriesPath === null)) continue
    assess.add("assess", check, null)
  }
  if (fired(assess)) return { intents: assess.intents, resume: assess.resume, escalate: [], withdraw: [] }

  const weaknesses = [...new Map(state.weaknesses.map((w) => [w.id, w])).values()].sort(severityThenId)
  const byId = new Map(weaknesses.map((w) => [w.id, w]))

  const retest = stageFor(liveIds, facts.round)
  for (const w of weaknesses) {
    if (w.state === "remediated" && !facts.retested.has(w.id)) retest.add("retest", w.check, w)
  }

  const escalate: Escalation[] = []
  if (!fired(retest)) {
    const ledgerUnresolved = weaknesses.some((w) => w.check === "ledger-integrity" && w.state !== "verified")
    const exposed = exposedKeyAssets(weaknesses)
    for (const w of weaknesses) {
      if (w.state !== "open") continue
      const reason = escalationFor(w, ledgerUnresolved, exposed, facts.confirmed.has(w.id))
      if (reason !== null) escalate.push({ weakness_id: w.id, reason })
    }
  }
  const escalated = new Set(escalate.map((e) => e.weakness_id))
  const stateOf = (id: string | null): WeaknessState | null => {
    const w = id === null ? undefined : byId.get(id)
    if (w === undefined) return null
    return escalated.has(w.id) ? "escalated" : w.state
  }

  const withdraw = withdrawals(live, (i) => {
    if (i.action === "retest") return stateOf(i.weakness_id) === "remediated" ? null : "nothing to retest"
    if (i.action !== "fs-harden" && i.action !== "rotate-memory-key") return null
    const w = i.weakness_id === null ? undefined : byId.get(i.weakness_id)
    return stateOf(i.weakness_id) === "open" && w?.remediation === i.action ? null : "weakness is no longer open"
  })
  if (fired(retest)) return { intents: retest.intents, resume: retest.resume, escalate, withdraw }

  const gone = new Set(withdraw.map((w) => w.intent_id))
  const remediate = stageFor(new Set([...liveIds].filter((id) => !gone.has(id))), facts.round)
  for (const w of weaknesses) {
    if (w.state === "open" && !escalated.has(w.id) && w.remediation !== null) remediate.add(w.remediation, null, w)
  }
  return { intents: remediate.intents, resume: remediate.resume, escalate, withdraw }
}

export function goalsMet(state: DefendState): boolean {
  return state.weaknesses.every((w) => w.state === "verified") && !state.intents.some(isLive)
}
