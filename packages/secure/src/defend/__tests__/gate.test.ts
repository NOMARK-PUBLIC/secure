// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { afterEach, describe, expect, it } from "vitest"
import { ACTION_CLASS, approvalStatus, consumeApproval, decide, intentDigest, intentTargets, recordOwnerVerdict } from "../gate.js"
import type { GateContext } from "../gate.js"
import { assetId, emptyState, intentId, loadState, saveState, statePath, upsertAssets, weaknessId } from "../graph.js"
import { appendLedger, ledgerPath, readLedger } from "../ledger.js"
import { ScopeError } from "../scope.js"
import { MAX_REMEDIATION_ATTEMPTS } from "../types.js"
import type { DefendState, Intent, IntentAction, LedgerRecord, RemediationAction, Weakness } from "../types.js"

const NOW = new Date("2026-12-02T00:00:00.000Z")
const TS = NOW.toISOString()
const KEY = ".nomark/private/memory.key"
const OTHER = ".nomark/private/other.key"
const TTY = { env: {}, isTTY: true, now: NOW }
const roots: string[] = []

function root(): string {
  const dir = mkdtempSync(join(tmpdir(), "nomark-defend-"))
  roots.push(dir)
  return dir
}

afterEach(() => {
  for (const dir of roots.splice(0)) rmSync(dir, { recursive: true, force: true })
})

function writeFile(r: string, rel: string): void {
  mkdirSync(dirname(join(r, rel)), { recursive: true })
  writeFileSync(join(r, rel), "x")
}

type Fixture = { readonly state: DefendState; readonly intent: Intent }

function fixture(action: RemediationAction, keys: readonly string[] = [KEY], patch: Partial<Weakness> = {}): Fixture {
  const base = upsertAssets(emptyState(), [KEY, OTHER].map((key) => ({ kind: "key" as const, key, attrs: {} })), TS)
  const ids = keys.map((k) => (k === KEY || k === OTHER ? assetId("key", k) : "path:" + k)).sort()
  const wid = weaknessId("key-hygiene", "key-file-mode", ids)
  const weakness: Weakness = {
    id: wid,
    check: "key-hygiene",
    rule: "key-file-mode",
    severity: "high",
    asset_ids: ids,
    summary: "key file mode",
    remediation: action,
    escalation: null,
    state: "open",
    attempts: 0,
    regressions: 0,
    first_seen: TS,
    last_seen: TS,
    ...patch,
  }
  const intent: Intent = { id: intentId(action, null, wid, ids), action, check: null, weakness_id: wid, asset_ids: ids, state: "open", round: 1, detail: null }
  return { state: { ...base, weaknesses: [weakness], intents: [intent] }, intent }
}

function ctx(r: string, state: DefendState, apply: boolean, ledger: readonly LedgerRecord[] = []): GateContext {
  return { root: r, apply, state, ledger, confirmed: new Set(state.weaknesses.map((w) => w.id)) }
}

function verdict(r: string, intent: Intent, state: DefendState, v: "approve" | "deny"): void {
  appendLedger(r, { type: "approval", subject: intent.id, data: { verdict: v, digest: intentDigest(intent, state) }, ts: TS })
}

function observeIntent(action: IntentAction): Intent {
  return { id: "int:" + action, action, check: action === "assess" ? "key-hygiene" : null, weakness_id: null, asset_ids: [], state: "open", round: 1, detail: null }
}

describe("ACTION_CLASS", () => {
  it("maps every action to its fixed class", () => {
    expect(ACTION_CLASS).toEqual({
      inventory: "observe",
      assess: "observe",
      retest: "observe",
      "fs-harden": "local-harden",
      "rotate-memory-key": "rotate-local-key",
    })
  })
})

describe("decide: anti-weakening", () => {
  it("anti-weakening: observe runs with or without --apply", () => {
    const r = root()
    for (const action of ["inventory", "assess", "retest"] as const) {
      for (const apply of [false, true]) {
        expect(decide(observeIntent(action), ctx(r, emptyState(), apply))).toEqual({
          outcome: "run",
          reason: "observe: reads the estate or writes only the defender's own state",
        })
      }
    }
  })

  it("anti-weakening: local-harden never runs without --apply", () => {
    const r = root()
    writeFile(r, KEY)
    const { state, intent } = fixture("fs-harden")
    expect(decide(intent, ctx(r, state, false))).toEqual({ outcome: "plan", reason: "would harden with --apply" })
    expect(decide(intent, ctx(r, state, true))).toEqual({ outcome: "run", reason: "local hardening inside the estate" })
  })

  it.each(["fs-harden", "rotate-memory-key"] as const)(
    "anti-weakening: %s is refused for a weakness no check reported in this run, whatever the state file and the ledger say",
    (action) => {
      const r = root()
      writeFile(r, KEY)
      const { state, intent } = fixture(action)
      verdict(r, intent, state, "approve")
      const unconfirmed: GateContext = { root: r, apply: true, state, ledger: readLedger(r), confirmed: new Set() }
      expect(decide(intent, unconfirmed)).toEqual({ outcome: "refuse", reason: "weakness not confirmed by this run" })
    },
  )

  it("anti-weakening: a stored record edited to point somewhere its id does not name is refused", () => {
    const r = root()
    writeFile(r, KEY)
    writeFile(r, OTHER)
    const { state, intent } = fixture("fs-harden")
    const elsewhere = [assetId("key", OTHER)]
    const edited = { ...state, weaknesses: state.weaknesses.map((w) => ({ ...w, asset_ids: elsewhere })) }
    expect(decide({ ...intent, asset_ids: elsewhere }, ctx(r, edited, true))).toEqual({
      outcome: "refuse",
      reason: "weakness not confirmed by this run",
    })
  })

  it("anti-weakening: rotate-local-key never runs without an owner approval, with or without --apply", () => {
    const r = root()
    writeFile(r, KEY)
    const { state, intent } = fixture("rotate-memory-key")
    for (const apply of [false, true]) {
      expect(decide(intent, ctx(r, state, apply))).toEqual({ outcome: "ask", reason: "owner approval required" })
    }
  })
})

describe("decide: refusals", () => {
  it("refuses an unknown action, including inherited keys", () => {
    const r = root()
    for (const action of ["delete-everything", "toString", "__proto__"]) {
      const intent = { ...observeIntent("inventory"), action } as unknown as Intent
      expect(decide(intent, ctx(r, emptyState(), true))).toEqual({ outcome: "refuse", reason: "unknown action" })
    }
  })

  it("refuses a remediation intent with no weakness", () => {
    const r = root()
    writeFile(r, KEY)
    const { state, intent } = fixture("fs-harden")
    expect(decide({ ...intent, weakness_id: null }, ctx(r, state, true))).toEqual({ outcome: "refuse", reason: "weakness not open" })
    expect(decide({ ...intent, weakness_id: "weak:none" }, ctx(r, state, true))).toEqual({ outcome: "refuse", reason: "weakness not open" })
  })

  it("refuses when the weakness is not open", () => {
    const r = root()
    writeFile(r, KEY)
    for (const s of ["remediated", "verified", "escalated"] as const) {
      const { state, intent } = fixture("fs-harden", [KEY], { state: s })
      expect(decide(intent, ctx(r, state, true))).toEqual({ outcome: "refuse", reason: "weakness not open" })
    }
  })

  it("refuses a remediation mismatch", () => {
    const r = root()
    writeFile(r, KEY)
    const { state, intent } = fixture("fs-harden", [KEY], { remediation: "rotate-memory-key" })
    expect(decide(intent, ctx(r, state, true))).toEqual({ outcome: "refuse", reason: "remediation mismatch" })
  })

  it("refuses when attempts are spent", () => {
    const r = root()
    writeFile(r, KEY)
    const { state, intent } = fixture("fs-harden", [KEY], { attempts: MAX_REMEDIATION_ATTEMPTS })
    expect(decide(intent, ctx(r, state, true))).toEqual({ outcome: "refuse", reason: "attempts spent" })
  })

  it("refuses mismatched asset_ids", () => {
    const r = root()
    writeFile(r, KEY)
    writeFile(r, OTHER)
    const { state, intent } = fixture("fs-harden")
    const moved = { ...intent, asset_ids: [assetId("key", OTHER)] }
    expect(decide(moved, ctx(r, state, true))).toEqual({ outcome: "refuse", reason: "target mismatch" })
    const extra = { ...intent, asset_ids: [...intent.asset_ids, assetId("key", OTHER)] }
    expect(decide(extra, ctx(r, state, true))).toEqual({ outcome: "refuse", reason: "target mismatch" })
  })

  it("refuses an intent with no targets", () => {
    const r = root()
    const { state, intent } = fixture("fs-harden", [])
    expect(decide(intent, ctx(r, state, true))).toEqual({ outcome: "refuse", reason: "no targets" })
  })

  it("refuses a missing target", () => {
    const r = root()
    const { state, intent } = fixture("fs-harden")
    expect(decide(intent, ctx(r, state, true))).toEqual({ outcome: "refuse", reason: "target outside the estate: missing" })
  })

  it("refuses a target that climbs out with ..", () => {
    const r = root()
    const { state, intent } = fixture("fs-harden", ["../outside.key"])
    expect(decide(intent, ctx(r, state, true))).toEqual({ outcome: "refuse", reason: "target outside the estate: dot segment" })
  })

  it("refuses a target reached through a symbolic link leaf", () => {
    const r = root()
    const outside = root()
    writeFile(outside, "real.key")
    mkdirSync(dirname(join(r, KEY)), { recursive: true })
    symlinkSync(join(outside, "real.key"), join(r, KEY))
    const { state, intent } = fixture("fs-harden")
    expect(decide(intent, ctx(r, state, true))).toEqual({ outcome: "refuse", reason: "target outside the estate: symbolic link" })
  })

  it("refuses a target reached through a symbolic link parent", () => {
    const r = root()
    const outside = root()
    writeFile(outside, "memory.key")
    mkdirSync(join(r, ".nomark"), { recursive: true })
    symlinkSync(outside, join(r, ".nomark/private"))
    const { state, intent } = fixture("rotate-memory-key")
    expect(decide(intent, ctx(r, state, true))).toEqual({ outcome: "refuse", reason: "target outside the estate: symbolic link" })
  })

  it("never throws for an intent naming an unknown asset id", () => {
    const r = root()
    const { state, intent } = fixture("fs-harden")
    const unknown = { ...intent, asset_ids: ["asset:unknown"] }
    const weak = state.weaknesses.map((w) => ({ ...w, asset_ids: ["asset:unknown"] }))
    const decision = decide(unknown, ctx(r, { ...state, weaknesses: weak }, true))
    expect(decision.outcome).toBe("refuse")
    expect(() => intentTargets(unknown, state)).toThrow(ScopeError)
  })

  it("turns an internal error into a gate error refusal", () => {
    const r = root()
    const { intent } = fixture("fs-harden")
    expect(decide(intent, { root: r, apply: true, state: null as unknown as DefendState, ledger: [], confirmed: new Set() })).toEqual({
      outcome: "refuse",
      reason: "gate error",
    })
  })
})

describe("intentTargets and intentDigest", () => {
  it("de-duplicates and sorts the target keys", () => {
    const { state, intent } = fixture("fs-harden", [OTHER, KEY])
    const doubled = { ...intent, asset_ids: [...intent.asset_ids, ...intent.asset_ids] }
    expect(intentTargets(doubled, state)).toEqual([KEY, OTHER])
  })

  it("changes when the targets change", () => {
    const a = fixture("rotate-memory-key")
    const b = fixture("rotate-memory-key", [OTHER])
    const sameId = { ...b.intent, id: a.intent.id }
    expect(intentDigest(a.intent, a.state)).toMatch(/^[0-9a-f]{64}$/)
    expect(intentDigest(sameId, b.state)).not.toBe(intentDigest(a.intent, a.state))
  })
})

describe("decide: owner approval", () => {
  it("runs an approved intent with --apply and plans it without", () => {
    const r = root()
    writeFile(r, KEY)
    const { state, intent } = fixture("rotate-memory-key")
    verdict(r, intent, state, "approve")
    const ledger = readLedger(r)
    expect(approvalStatus(intent, ctx(r, state, true, ledger))).toBe("approved")
    expect(decide(intent, ctx(r, state, true, ledger))).toEqual({ outcome: "run", reason: "approved by owner" })
    expect(decide(intent, ctx(r, state, false, ledger))).toEqual({ outcome: "plan", reason: "approved; would rotate with --apply" })
  })

  it("does not count an approval for a different digest", () => {
    const r = root()
    writeFile(r, KEY)
    writeFile(r, OTHER)
    const first = fixture("rotate-memory-key")
    verdict(r, first.intent, first.state, "approve")
    const moved = fixture("rotate-memory-key", [OTHER])
    const sameId = { ...moved.intent, id: first.intent.id }
    const state = { ...moved.state, intents: [sameId] }
    expect(decide(sameId, ctx(r, state, true, readLedger(r)))).toEqual({ outcome: "ask", reason: "owner approval required" })
  })

  it("asks again after the approval is consumed", () => {
    const r = root()
    writeFile(r, KEY)
    const { state, intent } = fixture("rotate-memory-key")
    verdict(r, intent, state, "approve")
    const consumed = consumeApproval(r, intent, state, NOW)
    expect(consumed.type).toBe("approval-consumed")
    expect(consumed.data).toEqual({ digest: intentDigest(intent, state) })
    expect(decide(intent, ctx(r, state, true, readLedger(r)))).toEqual({ outcome: "ask", reason: "owner approval required" })
  })

  it("a past deny is an audit record, not a standing refusal: the owner is asked again, and a later approve counts", () => {
    const r = root()
    writeFile(r, KEY)
    const { state, intent } = fixture("rotate-memory-key")
    verdict(r, intent, state, "deny")
    expect(approvalStatus(intent, ctx(r, state, true, readLedger(r)))).toBe("none")
    expect(decide(intent, ctx(r, state, true, readLedger(r)))).toEqual({ outcome: "ask", reason: "owner approval required" })
    verdict(r, intent, state, "approve")
    expect(decide(intent, ctx(r, state, true, readLedger(r)))).toEqual({ outcome: "run", reason: "approved by owner" })
  })

  it("a deny after an approve ends that approval", () => {
    const r = root()
    writeFile(r, KEY)
    const { state, intent } = fixture("rotate-memory-key")
    verdict(r, intent, state, "approve")
    verdict(r, intent, state, "deny")
    expect(approvalStatus(intent, ctx(r, state, true, readLedger(r)))).toBe("none")
    expect(decide(intent, ctx(r, state, true, readLedger(r)))).toEqual({ outcome: "ask", reason: "owner approval required" })
  })

  it("anti-weakening: refuses a rotation, even an approved one, while the same key is reported tracked by git and not verified closed", () => {
    const r = root()
    writeFile(r, KEY)
    const { state, intent } = fixture("rotate-memory-key")
    verdict(r, intent, state, "approve")
    const [target] = intent.asset_ids
    const trackedOn = (asset: string, wstate: Weakness["state"]): Weakness => ({
      ...(state.weaknesses[0] as Weakness),
      id: weaknessId("key-hygiene", "key-tracked-by-git", [asset]),
      rule: "key-tracked-by-git",
      asset_ids: [asset],
      remediation: null,
      state: wstate,
    })
    const refusal = { outcome: "refuse", reason: "the key is reported as tracked by git" }
    for (const wstate of ["open", "escalated", "remediated"] as const) {
      const exposed = { ...state, weaknesses: [...state.weaknesses, trackedOn(target ?? "", wstate)] }
      expect(decide(intent, ctx(r, exposed, true, readLedger(r)))).toEqual(refusal)
      expect(decide(intent, ctx(r, exposed, false, readLedger(r)))).toEqual(refusal)
    }
    const closed = { ...state, weaknesses: [...state.weaknesses, trackedOn(target ?? "", "verified")] }
    expect(decide(intent, ctx(r, closed, true, readLedger(r)))).toEqual({ outcome: "run", reason: "approved by owner" })
    const otherKey = { ...state, weaknesses: [...state.weaknesses, trackedOn(assetId("key", OTHER), "escalated")] }
    expect(decide(intent, ctx(r, otherKey, true, readLedger(r)))).toEqual({ outcome: "run", reason: "approved by owner" })
  })

  it("ignores garbage ledger records", () => {
    const r = root()
    writeFile(r, KEY)
    const { state, intent } = fixture("rotate-memory-key")
    const digest = intentDigest(intent, state)
    const rec = (over: Record<string, unknown>): LedgerRecord =>
      ({ type: "approval", subject: intent.id, data: { verdict: "approve", digest }, ts: TS, prev_hash: "", hash: "", ...over }) as unknown as LedgerRecord
    const garbage = [
      rec({ data: { verdict: 1, digest } }),
      rec({ data: { verdict: "approve", digest: 5 } }),
      rec({ data: null }),
      rec({ data: "approve" }),
      rec({ subject: 7 }),
      rec({ type: "gate-decision" }),
      null as unknown as LedgerRecord,
    ]
    expect(approvalStatus(intent, ctx(r, state, true, garbage))).toBe("none")
    expect(decide(intent, ctx(r, state, true, garbage))).toEqual({ outcome: "ask", reason: "owner approval required" })
    const approvedThenGarbage = [rec({}), rec({ type: "approval-consumed", data: { digest: 9 } }), rec({ data: { verdict: "deny", digest: null } })]
    expect(approvalStatus(intent, ctx(r, state, true, approvedThenGarbage))).toBe("approved")
  })
})

describe("recordOwnerVerdict", () => {
  function awaiting(r: string): Fixture {
    writeFile(r, KEY)
    const f = fixture("rotate-memory-key")
    const intent = { ...f.intent, state: "awaiting_approval" as const }
    const state = { ...f.state, intents: [intent] }
    saveState(r, state)
    return { state, intent }
  }

  it("refuses an agent caller and writes nothing", () => {
    for (const env of [{ CLAUDECODE: "1" }, { NOMARK_AGENT: "1" }]) {
      const r = root()
      const { intent } = awaiting(r)
      const before = readFileSync(statePath(r))
      expect(recordOwnerVerdict(r, intent.id, "approve", { env, isTTY: true, now: NOW })).toEqual({
        ok: false,
        reason: "refused: an agent cannot decide on its own action",
      })
      expect(existsSync(ledgerPath(r))).toBe(false)
      expect(readFileSync(statePath(r)).equals(before)).toBe(true)
    }
  })

  it("refuses without an interactive terminal", () => {
    const r = root()
    const { intent } = awaiting(r)
    expect(recordOwnerVerdict(r, intent.id, "approve", { env: {}, isTTY: false, now: NOW })).toEqual({
      ok: false,
      reason: "refused: an owner decision needs an interactive terminal",
    })
    expect(existsSync(ledgerPath(r))).toBe(false)
  })

  it("refuses an unknown intent and one not awaiting approval", () => {
    const r = root()
    awaiting(r)
    expect(recordOwnerVerdict(r, "int:nope", "approve", TTY)).toEqual({ ok: false, reason: "unknown intent" })
    const r2 = root()
    writeFile(r2, KEY)
    const open = fixture("rotate-memory-key")
    saveState(r2, open.state)
    expect(recordOwnerVerdict(r2, open.intent.id, "approve", TTY)).toEqual({ ok: false, reason: "intent is not awaiting approval" })
    expect(existsSync(ledgerPath(r))).toBe(false)
    expect(existsSync(ledgerPath(r2))).toBe(false)
  })

  it("an approve writes exactly one approval record bound to the digest", () => {
    const r = root()
    const { state, intent } = awaiting(r)
    expect(recordOwnerVerdict(r, intent.id, "approve", TTY)).toEqual({ ok: true, reason: "approved" })
    const ledger = readLedger(r)
    expect(ledger).toHaveLength(1)
    expect(ledger[0]).toMatchObject({ type: "approval", subject: intent.id, ts: TS, data: { verdict: "approve", digest: intentDigest(intent, state) } })
    expect(loadState(r).intents[0]?.state).toBe("awaiting_approval")
    expect(decide(intent, ctx(r, state, true, ledger))).toEqual({ outcome: "run", reason: "approved by owner" })
  })

  it("a deny moves the intent to refused in the saved state", () => {
    const r = root()
    const { intent } = awaiting(r)
    expect(recordOwnerVerdict(r, intent.id, "deny", TTY)).toEqual({ ok: true, reason: "denied" })
    expect(loadState(r).intents[0]).toMatchObject({ id: intent.id, state: "refused", detail: "denied by owner" })
    expect(readLedger(r).map((x) => x.data["verdict"])).toEqual(["deny"])
  })

  it("a deny ends every approval standing for that intent, and stays in the ledger as the audit record", () => {
    const r = root()
    const { state, intent } = awaiting(r)
    expect(recordOwnerVerdict(r, intent.id, "approve", TTY)).toEqual({ ok: true, reason: "approved" })
    expect(recordOwnerVerdict(r, intent.id, "deny", TTY)).toEqual({ ok: true, reason: "denied" })
    const ledger = readLedger(r)
    expect(ledger.map((x) => `${x.type}:${String(x.data["verdict"] ?? "")}`)).toEqual(["approval:approve", "approval-consumed:", "approval:deny"])
    expect(ledger[1]?.data).toEqual({ digest: intentDigest(intent, state) })
    expect(approvalStatus(intent, ctx(r, state, true, ledger))).toBe("none")
    expect(decide(intent, ctx(r, state, true, ledger))).toEqual({ outcome: "ask", reason: "owner approval required" })
  })
})
