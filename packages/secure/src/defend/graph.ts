// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// The defender's state store: asset, posture and intent graphs, one file per estate.
//
// Intent: one place reads, validates, mutates and atomically writes
// .nomark/private/defend/state.json, and one lock keeps two runs from interleaving.
// Failure Mode: a state file that is unparseable or fails validation throws
// DefendStateError; it is never silently reset, because a reset would erase escalations an
// attacker wants gone. loadState refuses a linked or non-directory component of the defender
// directory (checkDefendDir) with DefendFileError, as a write does, and creates nothing.
// The lock records the pid and where it was taken: the host name and, on Linux, the pid
// namespace (/proc/self/ns/pid; empty where there is no /proc). A live lock holder throws
// DefendLockError. A lock is taken over only when it was taken on this host in this pid
// namespace and its pid is provably dead (ESRCH), or is this process's own pid left by an
// earlier run. A lock taken elsewhere, one that does not say where (the old pid-only format)
// and one that cannot be read are never taken over: DefendLockError tells the owner to delete
// it by name once no run is active. Taking over is serialised by a token file, so two runs
// that both saw the dead pid cannot both end up inside; a run that stops while it holds the
// token leaves it, and the next run refuses until the owner removes it.
// Validation: pnpm exec vitest run src/defend/__tests__/graph.test.ts covers tampered
// files, linked directory components, file and directory modes, lock exclusion, stale-lock
// theft and locks from another host or pid namespace.
// Trust Boundary: state.json is untrusted input: anything that can write the estate can
// edit it, and a repository can commit a link at its path. It is opened through files.ts
// (no link followed, no special file, bounded size), then every field is type- and
// enum-checked and asset keys must be estate-relative.
// Invariants: every function except loadState, saveState and withStateLock is pure and
// never mutates its input. The file is written 0600 inside a 0700 directory via fsync and
// rename, so a reader sees the old state or the new one, never a torn write.

import { closeSync, openSync, readlinkSync, rmSync, writeFileSync } from "node:fs"
import { hostname } from "node:os"
import { join } from "node:path"
import { sha256Hex } from "../dlp/attest/hash.js"
import { checkDefendDir, ensureDefendDir, readBounded, readOwn, writeOwn } from "./files.js"
import { CHECK_IDS, DEFEND_DIR, LIVE_INTENT_STATES, LOCK_FILENAME, MAX_REMEDIATION_ATTEMPTS, SEVERITY_ORDER, STATE_FILENAME } from "./types.js"
import type {
  Asset,
  AssetKind,
  CheckId,
  CheckOutcome,
  DefendState,
  DiscoveredAsset,
  Intent,
  IntentAction,
  IntentState,
  MemoryLedgerAnchor,
  RemediationAction,
  Weakness,
  WeaknessState,
} from "./types.js"

export class DefendStateError extends Error {
  override name = "DefendStateError"
}

export class DefendLockError extends Error {
  override name = "DefendLockError"
}

const ASSET_KINDS: readonly AssetKind[] = ["key", "state-dir", "ledger", "secret-store", "manifest"]
const REMEDIATIONS: readonly RemediationAction[] = ["fs-harden", "rotate-memory-key"]
const INTENT_ACTIONS: readonly IntentAction[] = ["inventory", "assess", "retest", ...REMEDIATIONS]
const WEAKNESS_STATES: readonly WeaknessState[] = ["open", "remediated", "verified", "escalated"]
const INTENT_STATES: readonly IntentState[] = ["open", "running", "awaiting_approval", "applied", "failed", "refused"]

function shortHash(input: string): string {
  return sha256Hex(input).slice(0, 16)
}

function sortedIds(ids: readonly string[]): string {
  return [...ids].sort().join(",")
}

export function assetId(kind: AssetKind, key: string): string {
  return "asset:" + shortHash(kind + "\n" + key)
}

export function weaknessId(check: CheckId, rule: string, assetIds: readonly string[]): string {
  return "weak:" + shortHash(check + "\n" + rule + "\n" + sortedIds(assetIds))
}

export function intentId(action: IntentAction, check: CheckId | null, weaknessId: string | null, assetIds: readonly string[]): string {
  return "int:" + shortHash([action, check ?? "", weaknessId ?? "", sortedIds(assetIds)].join("\n"))
}

export function defendDir(root: string): string {
  return join(root, DEFEND_DIR)
}

export function statePath(root: string): string {
  return join(defendDir(root), STATE_FILENAME)
}

export function emptyState(): DefendState {
  return { version: 1, assets: [], weaknesses: [], intents: [], inventory_ts: null, memory_ledger_anchor: null, not_assessed: [] }
}

// ── Validation ──

type Validator = (value: unknown, at: string) => void

function fail(at: string, what: string): never {
  throw new DefendStateError(`defend state ${at}: ${what}`)
}

function record(value: unknown, at: string): Readonly<Record<string, unknown>> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) fail(at, "not an object")
  return value as Readonly<Record<string, unknown>>
}

const str: Validator = (v, at) => {
  if (typeof v !== "string") fail(at, "not a string")
}

const count: Validator = (v, at) => {
  if (typeof v !== "number" || !Number.isInteger(v) || v < 0) fail(at, "not a non-negative integer")
}

function nullable(inner: Validator): Validator {
  return (v, at) => {
    if (v !== null) inner(v, at)
  }
}

function oneOf(values: readonly string[]): Validator {
  return (v, at) => {
    if (typeof v !== "string" || !values.includes(v)) fail(at, "not a known value")
  }
}

function list(each: Validator): Validator {
  return (v, at) => {
    if (!Array.isArray(v)) fail(at, "not an array")
    v.forEach((item, i) => each(item, `${at}[${i}]`))
  }
}

function shape(fields: Readonly<Record<string, Validator>>): Validator {
  return (v, at) => {
    const r = record(v, at)
    for (const [name, check] of Object.entries(fields)) check(r[name], `${at}.${name}`)
  }
}

const assetKey: Validator = (v, at) => {
  str(v, at)
  const key = v as string
  if (key === "" || key.startsWith("/") || key.includes("\0") || key.split("/").includes("..")) fail(at, "not an estate-relative path")
}

const attrs: Validator = (v, at) => {
  for (const [name, value] of Object.entries(record(v, at))) {
    if (value !== null && !["string", "number", "boolean"].includes(typeof value)) fail(`${at}.${name}`, "not a primitive")
  }
}

const version: Validator = (v, at) => {
  if (v !== 1) fail(at, "unsupported version")
}

const validateState = shape({
  version,
  assets: list(shape({ id: str, kind: oneOf(ASSET_KINDS), key: assetKey, attrs, first_seen: str, last_seen: str })),
  weaknesses: list(
    shape({
      id: str,
      check: oneOf(CHECK_IDS),
      rule: str,
      severity: oneOf(SEVERITY_ORDER),
      asset_ids: list(str),
      summary: str,
      remediation: nullable(oneOf(REMEDIATIONS)),
      escalation: nullable(str),
      state: oneOf(WEAKNESS_STATES),
      attempts: count,
      regressions: count,
      first_seen: str,
      last_seen: str,
    }),
  ),
  intents: list(
    shape({
      id: str,
      action: oneOf(INTENT_ACTIONS),
      check: nullable(oneOf(CHECK_IDS)),
      weakness_id: nullable(str),
      asset_ids: list(str),
      state: oneOf(INTENT_STATES),
      round: count,
      detail: nullable(str),
    }),
  ),
  inventory_ts: nullable(str),
  memory_ledger_anchor: nullable(shape({ count, head: str, ts: str })),
  not_assessed: list(shape({ check: oneOf(CHECK_IDS), reason: str })),
})

function errorCode(err: unknown): unknown {
  return typeof err === "object" && err !== null ? (err as { readonly code?: unknown }).code : undefined
}

// ── File I/O ──

const MAX_STATE_BYTES = 16 * 1024 * 1024

export function loadState(root: string): DefendState {
  checkDefendDir(root)
  const raw = readOwn(statePath(root), MAX_STATE_BYTES, "the state file")
  if (raw === null) return emptyState()
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    throw new DefendStateError("defend state: not valid JSON")
  }
  validateState(parsed, "$")
  return parsed as DefendState
}

export function saveState(root: string, state: DefendState): void {
  writeOwn(ensureDefendDir(root), STATE_FILENAME, JSON.stringify(state, null, 2) + "\n")
}

function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return errorCode(err) !== "ESRCH"
  }
}

/** Locks this process holds. A lock file naming this pid that is not here was left by an earlier process with the same pid. */
const held = new Set<string>()

/** Where a pid means something: the host and, on Linux, the pid namespace. Empty where there is no /proc. */
type LockPlace = { readonly host: string; readonly pidns: string }

type LockOwner = LockPlace & { readonly pid: number; readonly raw: string }

function ownPlace(): LockPlace {
  let pidns = ""
  try {
    pidns = readlinkSync("/proc/self/ns/pid")
  } catch {
    pidns = ""
  }
  return { host: hostname(), pidns }
}

/** What a lock file holds for a process here: its pid and where that pid means something. */
export function lockRecord(pid: number): string {
  return JSON.stringify({ pid, ...ownPlace() })
}

const MAX_LOCK_BYTES = 1024

function lockOwner(lock: string): LockOwner | "absent" | "unreadable" {
  const read = readBounded(lock, MAX_LOCK_BYTES)
  if ("refused" in read) return read.refused === "absent" ? "absent" : "unreadable"
  const raw = read.data.toString("utf8")
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    return "unreadable"
  }
  if (typeof parsed !== "object" || parsed === null) return "unreadable"
  const { pid, host, pidns } = parsed as Readonly<Record<string, unknown>>
  if (typeof pid !== "number" || !Number.isSafeInteger(pid) || pid < 1 || typeof host !== "string" || typeof pidns !== "string") return "unreadable"
  return { pid, host, pidns, raw }
}

/** True when this call created the file; false when it was already there. */
function createWithOwner(path: string): boolean {
  let fd: number
  try {
    fd = openSync(path, "wx", 0o600)
  } catch (err) {
    if (errorCode(err) !== "EEXIST") throw err
    return false
  }
  try {
    writeFileSync(fd, lockRecord(process.pid))
  } finally {
    closeSync(fd)
  }
  return true
}

function acquireLock(lock: string): void {
  for (let attempt = 0; attempt < 3; attempt++) {
    if (createWithOwner(lock)) return
    const owner = lockOwner(lock)
    if (owner === "absent") continue
    // A pid read from another host or pid namespace, or from a lock that does not say where it was taken, says nothing about liveness here.
    const here = ownPlace()
    if (owner === "unreadable" || owner.host !== here.host || owner.pidns !== here.pidns) {
      throw new DefendLockError(
        `defend state lock is held by a process this one cannot see; once no run is active, the owner should delete ${DEFEND_DIR}/${LOCK_FILENAME} by name`,
      )
    }
    if (owner.pid === process.pid ? held.has(lock) : isAlive(owner.pid)) {
      throw new DefendLockError(`defend state is locked by pid ${owner.pid}; if no defender is running, delete ${DEFEND_DIR}/${LOCK_FILENAME}`)
    }
    // Taking over a dead owner's lock is two steps, remove then create. Without a token a second
    // taker that read the same dead pid would remove the first taker's new lock and both would be inside.
    const token = `${lock}.steal`
    if (!createWithOwner(token)) {
      throw new DefendLockError(
        `another run is taking over a stale defend lock, or stopped while doing so; once no run is active, delete ${DEFEND_DIR}/${LOCK_FILENAME}.steal`
      )
    }
    try {
      const current = lockOwner(lock)
      if (current !== "absent" && current !== "unreadable" && current.raw === owner.raw) rmSync(lock, { force: true })
    } finally {
      rmSync(token, { force: true })
    }
  }
  throw new DefendLockError("defend state lock could not be acquired")
}

export function withStateLock<T>(root: string, fn: () => T): T {
  const lock = join(ensureDefendDir(root), LOCK_FILENAME)
  acquireLock(lock)
  held.add(lock)
  try {
    return fn()
  } finally {
    held.delete(lock)
    rmSync(lock, { force: true })
  }
}

// ── Pure transitions ──

export function upsertAssets(state: DefendState, found: readonly DiscoveredAsset[], ts: string): DefendState {
  const previous = new Map(state.assets.map((a) => [a.id, a]))
  const next = new Map<string, Asset>()
  for (const f of found) {
    const id = assetId(f.kind, f.key)
    next.set(id, { kind: f.kind, key: f.key, attrs: f.attrs, id, first_seen: previous.get(id)?.first_seen ?? ts, last_seen: ts })
  }
  return { ...state, assets: [...next.values()], inventory_ts: ts }
}

function stateFor(remediation: RemediationAction | null, attempts: number): WeaknessState {
  return remediation !== null && attempts < MAX_REMEDIATION_ATTEMPTS ? "open" : "escalated"
}

const UNLISTED_PREFIX = "path:"

/** The ids a finding's asset keys stand for: the inventory's id, or "path:<key>" for a place the inventory does not hold. */
export function findingAssetIds(state: DefendState, assetKeys: readonly string[]): readonly string[] {
  const byKey = new Map<string, string>()
  for (const a of state.assets) if (!byKey.has(a.key)) byKey.set(a.key, a.id)
  return [...new Set(assetKeys.map((key) => byKey.get(key) ?? UNLISTED_PREFIX + key))].sort()
}

/** The estate-relative path an asset id stands for, or null when the state does not know the id. Untrusted: resolve it before use. */
export function assetKeyFor(state: DefendState, id: string): string | null {
  if (id.startsWith(UNLISTED_PREFIX)) return id.slice(UNLISTED_PREFIX.length)
  return state.assets.find((a) => a.id === id)?.key ?? null
}

/** True when the outcome says nothing about the rule: the check did not run, or looked only in part and did not judge it. */
export function leftUnjudged(outcome: CheckOutcome, rule: string): boolean {
  if (!outcome.ran) return true
  if (outcome.skipped === null) return false
  return outcome.unjudged === undefined || outcome.unjudged.some((r) => rule === r || rule.startsWith(`${r}:`))
}

/** The weakness id each finding of an outcome stands for, in the outcome's order. */
export function reportedIds(state: DefendState, outcome: CheckOutcome): readonly string[] {
  return outcome.findings.map((f) => weaknessId(outcome.check, f.rule, findingAssetIds(state, f.asset_keys)))
}

export function applyCheckOutcome(state: DefendState, outcome: CheckOutcome, ts: string): DefendState {
  if (!outcome.ran) return state
  const weaknesses = new Map(state.weaknesses.map((w) => [w.id, w]))
  const reported = new Set<string>()
  for (const f of outcome.findings) {
    const asset_ids = findingAssetIds(state, f.asset_keys)
    const id = weaknessId(outcome.check, f.rule, asset_ids)
    reported.add(id)
    const prior = weaknesses.get(id)
    // What the check says now replaces what the stored record said; only its history is carried over.
    const fresh = {
      id,
      check: outcome.check,
      rule: f.rule,
      severity: f.severity,
      asset_ids,
      summary: f.summary,
      remediation: f.remediation,
      escalation: f.escalation,
      last_seen: ts,
    }
    if (prior === undefined) {
      weaknesses.set(id, { ...fresh, state: stateFor(f.remediation, 0), attempts: 0, regressions: 0, first_seen: ts })
    } else if (prior.state === "remediated") {
      weaknesses.set(id, { ...prior, ...fresh })
    } else {
      const regressions = prior.regressions + (prior.state === "verified" ? 1 : 0)
      weaknesses.set(id, { ...prior, ...fresh, regressions, state: stateFor(f.remediation, prior.attempts) })
    }
  }
  // Not reported closes a weakness only where the check looked: a rule it could not judge keeps its escalations.
  const result = [...weaknesses.values()].map((w): Weakness =>
    w.check === outcome.check && !reported.has(w.id) && (w.state === "open" || w.state === "escalated") && !leftUnjudged(outcome, w.rule)
      ? { ...w, state: "verified" }
      : w,
  )
  return { ...state, weaknesses: result }
}

export function addIntents(state: DefendState, intents: readonly Intent[]): DefendState {
  const live = new Set(state.intents.filter((i) => LIVE_INTENT_STATES.includes(i.state)).map((i) => i.id))
  const batch = new Set<string>()
  for (const i of intents) {
    if (live.has(i.id) || batch.has(i.id)) throw new DefendStateError(`duplicate intent ${i.id}`)
    batch.add(i.id)
  }
  return { ...state, intents: [...state.intents.filter((i) => !batch.has(i.id)), ...intents] }
}

export function transitionIntent(state: DefendState, id: string, from: IntentState, to: IntentState, detail?: string): DefendState {
  const current = state.intents.find((i) => i.id === id)
  if (current === undefined) throw new DefendStateError(`unknown intent ${id}`)
  if (current.state !== from) throw new DefendStateError(`intent ${id} is ${current.state}, not ${from}`)
  return { ...state, intents: state.intents.map((i) => (i === current ? { ...i, state: to, detail: detail ?? i.detail } : i)) }
}

export function prepareRun(state: DefendState): DefendState {
  const intents = state.intents
    .filter((i) => i.state !== "applied" && i.state !== "failed" && i.state !== "refused")
    .map((i): Intent => (i.state === "running" ? { ...i, state: "open" } : i))
  return { ...state, intents }
}

export function setWeakness(
  state: DefendState,
  id: string,
  patch: {
    readonly state?: WeaknessState
    readonly attempts?: number
    readonly regressions?: number
    readonly escalation?: string | null
  },
): DefendState {
  if (!state.weaknesses.some((w) => w.id === id)) throw new DefendStateError(`unknown weakness ${id}`)
  return {
    ...state,
    weaknesses: state.weaknesses.map((w) =>
      w.id === id
        ? {
            ...w,
            state: patch.state ?? w.state,
            attempts: patch.attempts ?? w.attempts,
            regressions: patch.regressions ?? w.regressions,
            escalation: patch.escalation === undefined ? w.escalation : patch.escalation,
          }
        : w,
    ),
  }
}

export function setMemoryLedgerAnchor(state: DefendState, anchor: MemoryLedgerAnchor | null): DefendState {
  return { ...state, memory_ledger_anchor: anchor }
}

export function setNotAssessed(state: DefendState, notAssessed: DefendState["not_assessed"]): DefendState {
  return { ...state, not_assessed: notAssessed }
}
