// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// The autonomous defender's shared contract (F-107 DEF-001).
//
// The defender runs the loop of an autonomous penetration agent with the verb
// inverted. An attacker's asset graph is what the target exposes; ours is what
// we own. Its finding is a proven vulnerability; ours is a weakness to remove.
// Its worker exploits one intent; ours hardens one. Its retester asks whether
// the exploit still reproduces; ours asks the same question of the fix.
//
// Only shapes used by more than one module live here. Nothing in this file
// reads or writes anything.

export type Severity = "critical" | "high" | "medium" | "low"

/** Ascending. Index comparison is the only ordering the defender uses. */
export const SEVERITY_ORDER: readonly Severity[] = ["low", "medium", "high", "critical"]

// ── Asset graph: what exists in the estate we defend ──

export type AssetKind = "key" | "state-dir" | "ledger" | "secret-store" | "manifest"

export type AssetAttrs = Readonly<Record<string, string | number | boolean | null>>

/** What a discovery pass reports, before it has an identity in the state. */
export type DiscoveredAsset = {
  readonly kind: AssetKind
  /** Dedup key within the kind: the estate-relative POSIX path. */
  readonly key: string
  /** Stat-derived facts only (mode, size, mtime). Never file content. */
  readonly attrs: AssetAttrs
}

export type Asset = DiscoveredAsset & {
  readonly id: string
  readonly first_seen: string
  readonly last_seen: string
}

// ── Posture graph: how far each asset has been assessed and hardened ──

export type CheckId = "key-hygiene" | "ledger-integrity" | "secret-exposure" | "advisories"

export const CHECK_IDS: readonly CheckId[] = ["key-hygiene", "ledger-integrity", "secret-exposure", "advisories"]

/** The remediations a worker exists for. A weakness with none is the owner's to resolve. */
export type RemediationAction = "fs-harden" | "rotate-memory-key"

/** One thing a check observed. Becomes a Weakness once it has an identity in the state. */
export type Finding = {
  readonly check: CheckId
  /** Stable rule name within the check, e.g. "key-file-mode". */
  readonly rule: string
  readonly severity: Severity
  /** Asset dedup keys (estate-relative POSIX paths) the finding is anchored to. */
  readonly asset_keys: readonly string[]
  /** Content-free: names the rule and the place, never a secret or a matched value. */
  readonly summary: string
  readonly remediation: RemediationAction | null
  /** Why the owner must act: set when no remediation exists or it must not run unattended. */
  readonly escalation: string | null
}

/**
 * A check that could not look says so. "Did not run" is never "clean".
 * ran=false: nothing was evaluated; findings is empty and proves nothing.
 * ran=true with skipped set: part of the check could not look; the reason names the part,
 * and unjudged names the rules that part covers. A rule it did not judge is neither closed
 * nor retested as fixed on this outcome.
 */
export type CheckOutcome = {
  readonly check: CheckId
  readonly ran: boolean
  readonly findings: readonly Finding[]
  readonly skipped: string | null
  /** With skipped set: the rules not judged; "a" also covers "a:<suffix>". Absent: no rule of this check was judged. */
  readonly unjudged?: readonly string[]
}

/** Everything a check may read. Checks never write. */
export type CheckContext = {
  readonly root: string
  readonly state: DefendState
  readonly now: Date
  readonly maxKeyAgeDays: number
  /** A pnpm audit JSON file supplied by the operator, or null when none was given. */
  readonly advisoriesPath: string | null
}

export const DEFAULT_MAX_KEY_AGE_DAYS = 90

/**
 * open        found, a remediation exists and has attempts left
 * remediated  a worker applied a remediation; not yet retested
 * verified    a retest after the remediation returned "fixed", or the weakness is no longer detected
 * escalated   no remediation exists, a prerequisite is unmet, or the attempts are spent
 */
export type WeaknessState = "open" | "remediated" | "verified" | "escalated"

export type Weakness = {
  readonly id: string
  readonly check: CheckId
  readonly rule: string
  readonly severity: Severity
  readonly asset_ids: readonly string[]
  readonly summary: string
  readonly remediation: RemediationAction | null
  readonly escalation: string | null
  readonly state: WeaknessState
  /** Remediation attempts since the last retest that returned "fixed". MAX_REMEDIATION_ATTEMPTS is the ceiling. */
  readonly attempts: number
  /** Times a remediated or verified weakness was found again. */
  readonly regressions: number
  readonly first_seen: string
  readonly last_seen: string
}

export const MAX_REMEDIATION_ATTEMPTS = 2

// ── Intents: one unit of work, produced only by the planner ──

export type IntentAction = "inventory" | "assess" | "retest" | RemediationAction

/**
 * observe           reads the estate, or writes only the defender's own state
 * local-harden      a reversible change to file modes inside the estate
 * rotate-local-key  replaces key material held inside the estate
 * Anything that reaches outside the estate has no class here: the defender does not do it.
 */
export type ActionClass = "observe" | "local-harden" | "rotate-local-key"

export type IntentState = "open" | "running" | "awaiting_approval" | "applied" | "failed" | "refused"

/** States in which an intent still blocks a duplicate from being created. */
export const LIVE_INTENT_STATES: readonly IntentState[] = ["open", "running", "awaiting_approval"]

export type Intent = {
  /** Derived from what the intent does and to what, so it is the same across runs. */
  readonly id: string
  readonly action: IntentAction
  /** The check to run, for "assess". */
  readonly check: CheckId | null
  /** The weakness acted on, for a remediation or a retest. */
  readonly weakness_id: string | null
  readonly asset_ids: readonly string[]
  readonly state: IntentState
  /** The planner round that produced it. */
  readonly round: number
  /** Outcome in words, content-free. */
  readonly detail: string | null
}

// ── State file: a cache of the last run. Probes are the truth, not this. ──

/** Where the memory-integrity ledger stood when last seen; a shorter ledger later is a rollback. */
export type MemoryLedgerAnchor = {
  readonly count: number
  readonly head: string
  readonly ts: string
}

export type DefendState = {
  readonly version: 1
  readonly assets: readonly Asset[]
  readonly weaknesses: readonly Weakness[]
  readonly intents: readonly Intent[]
  readonly inventory_ts: string | null
  readonly memory_ledger_anchor: MemoryLedgerAnchor | null
  /** Checks the last run could not look with, in whole or in part. Kept so `status` does not read as clean. */
  readonly not_assessed: readonly { readonly check: CheckId; readonly reason: string }[]
}

// ── Decision ledger ──

export type LedgerEventType =
  | "gate-decision"
  | "approval"
  | "approval-consumed"
  | "worker-result"
  | "retest"
  | "signal"
  | "rotation"
  | "recovery"

export type LedgerData = Readonly<Record<string, string | number | boolean | null>>

export type LedgerEvent = {
  readonly type: LedgerEventType
  /** What the event is about: an intent id, a weakness id, or a rule id. */
  readonly subject: string
  /** Ids, counts, hashes and enumerated words only. Never a path's content, a secret, or a raw log line. */
  readonly data: LedgerData
  readonly ts?: string
}

export type LedgerRecord = {
  readonly type: LedgerEventType
  readonly subject: string
  readonly data: LedgerData
  readonly ts: string
  readonly prev_hash: string
  readonly hash: string
}

// ── Gate ──

/**
 * run     execute now
 * plan    would execute, but the run is plan-only
 * ask     waits for the owner's approval
 * refuse  never executes
 */
export type GateOutcome = "run" | "plan" | "ask" | "refuse"

export type GateDecision = {
  readonly outcome: GateOutcome
  readonly reason: string
}

// ── Workers, retest, run ──

export type WorkerResult = {
  readonly ok: boolean
  /** How many things in the estate were changed. */
  readonly changed: number
  /** Content-free outcome in words. */
  readonly detail: string
}

/** Only "fixed" closes a weakness. "inconclusive" never does. */
export type RetestVerdict = "fixed" | "reproduced" | "inconclusive"

export type TerminalReason =
  | "goals_met"
  | "quiescent"
  | "awaiting_approval"
  | "plan_only"
  | "budget_rounds"
  | "budget_changes"

export type RunReport = {
  readonly terminal: TerminalReason
  readonly rounds: number
  readonly changes: number
  readonly applied: boolean
  readonly assets: number
  readonly weaknesses: readonly Weakness[]
  /** Intents that would run with --apply, or that wait for approval. */
  readonly pending: readonly Intent[]
  /** Checks that could not look, with the reason. */
  readonly skipped: readonly { readonly check: CheckId; readonly reason: string }[]
}

// ── Where the defender keeps its own files ──

/** Inside .nomark/private so the state inherits that directory's ignore rule and 0700 mode. */
export const DEFEND_DIR = ".nomark/private/defend"
export const STATE_FILENAME = "state.json"
export const LEDGER_FILENAME = "ledger.jsonl"
export const LOCK_FILENAME = "state.lock"
export const PATCH_PLAN_FILENAME = "patch-plan.json"
