// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest"
import { emptyState, intentId } from "../graph.js"
import { goalsMet, planRound } from "../planner.js"
import type { RunFacts } from "../planner.js"
import { CHECK_IDS, MAX_REMEDIATION_ATTEMPTS } from "../types.js"
import type { CheckId, DefendState, Intent, IntentAction, IntentState, Weakness } from "../types.js"

const TS = "2026-12-01T00:00:00.000Z"
const ALL: readonly CheckId[] = CHECK_IDS
const BASE: readonly CheckId[] = ["key-hygiene", "ledger-integrity", "secret-exposure"]

class Everything extends Set<string> {
  override has(): boolean {
    return true
  }
}

function facts(patch: Partial<RunFacts> = {}): RunFacts {
  return { round: 3, inventoried: true, assessed: new Set(BASE), retested: new Set(), confirmed: new Everything(), advisoriesPath: null, ...patch }
}

function weak(id: string, patch: Partial<Weakness> = {}): Weakness {
  return {
    id,
    check: "key-hygiene",
    rule: "key-file-mode",
    severity: "high",
    asset_ids: ["asset:" + id],
    summary: "key file mode",
    remediation: "fs-harden",
    escalation: null,
    state: "open",
    attempts: 0,
    regressions: 0,
    first_seen: TS,
    last_seen: TS,
    ...patch,
  }
}

function intent(action: IntentAction, w: Weakness | null, state: IntentState = "open", check: CheckId | null = null): Intent {
  const assetIds = w === null ? [] : w.asset_ids
  const weaknessId = w === null ? null : w.id
  return { id: intentId(action, check, weaknessId, assetIds), action, check, weakness_id: weaknessId, asset_ids: assetIds, state, round: 1, detail: null }
}

function remediate(w: Weakness, round = 3): Intent {
  const action = w.remediation ?? "fs-harden"
  return { id: intentId(action, null, w.id, w.asset_ids), action, check: null, weakness_id: w.id, asset_ids: w.asset_ids, state: "open", round, detail: null }
}

function retest(w: Weakness, round = 3): Intent {
  return { id: intentId("retest", w.check, w.id, w.asset_ids), action: "retest", check: w.check, weakness_id: w.id, asset_ids: w.asset_ids, state: "open", round, detail: null }
}

function assess(check: CheckId, round = 3): Intent {
  return { id: intentId("assess", check, null, []), action: "assess", check, weakness_id: null, asset_ids: [], state: "open", round, detail: null }
}

function inventory(round = 3): Intent {
  return { id: intentId("inventory", null, null, []), action: "inventory", check: null, weakness_id: null, asset_ids: [], state: "open", round, detail: null }
}

function state(weaknesses: readonly Weakness[], intents: readonly Intent[] = []): DefendState {
  return { ...emptyState(), weaknesses, intents }
}

function deepFreeze<T>(value: T): T {
  if (typeof value === "object" && value !== null && !Object.isFrozen(value)) {
    Object.freeze(value)
    for (const v of Object.values(value)) deepFreeze(v)
  }
  return value
}

describe("stage A: inventory", () => {
  it("emits exactly the inventory intent on an empty state", () => {
    expect(planRound(emptyState(), facts({ inventoried: false, assessed: new Set() }))).toEqual({
      intents: [inventory()],
      resume: [],
      escalate: [],
      withdraw: [],
    })
  })

  it("withdraws stale live observe intents and still emits inventory", () => {
    const w = weak("weak:a", { state: "remediated" })
    const staleInventory = intent("inventory", null, "awaiting_approval")
    const staleAssess = intent("assess", null, "open", "key-hygiene")
    const staleRetest = intent("retest", w, "running", "key-hygiene")
    const doneAssess = intent("assess", null, "applied", "secret-exposure")
    const fix = intent("fs-harden", weak("weak:gone"))
    const plan = planRound(state([w], [staleInventory, staleAssess, staleRetest, doneAssess, fix]), facts({ inventoried: false }))
    const reason = "superseded by a new run"
    expect(plan.withdraw).toEqual(
      [staleInventory.id, staleAssess.id, staleRetest.id].sort().map((intent_id) => ({ intent_id, reason })),
    )
    expect(plan.intents).toEqual([inventory()])
    expect(plan.intents[0]?.id).toBe(staleInventory.id)
    expect(plan.resume).toEqual([])
    expect(plan.escalate).toEqual([])
  })
})

describe("stage B: assess", () => {
  it("plans the three non-advisory checks in order without an advisories path", () => {
    const plan = planRound(emptyState(), facts({ assessed: new Set() }))
    expect(plan.intents).toEqual(BASE.map((c) => assess(c)))
  })

  it("plans all four checks with an advisories path", () => {
    const plan = planRound(emptyState(), facts({ assessed: new Set(), advisoriesPath: "/tmp/audit.json" }))
    expect(plan.intents).toEqual(ALL.map((c) => assess(c)))
  })

  it("skips checks already assessed", () => {
    const plan = planRound(emptyState(), facts({ assessed: new Set<CheckId>(["key-hygiene", "secret-exposure"]), advisoriesPath: "a.json" }))
    expect(plan.intents).toEqual([assess("ledger-integrity"), assess("advisories")])
  })

  it("does not withdraw remediation intents at stages A and B", () => {
    const gone = intent("fs-harden", weak("weak:gone"))
    const s = state([weak("weak:v", { state: "verified" })], [gone])
    expect(planRound(s, facts({ inventoried: false })).withdraw).toEqual([])
    const b = planRound(s, facts({ assessed: new Set() }))
    expect(b.withdraw).toEqual([])
    expect(b.intents).toEqual(BASE.map((c) => assess(c)))
  })
})

describe("stage C: retest", () => {
  it("emits one retest per remediated weakness, skipping those retested this run", () => {
    const a = weak("weak:a", { state: "remediated" })
    const b = weak("weak:b", { state: "remediated", check: "secret-exposure" })
    const c = weak("weak:c", { state: "remediated" })
    const plan = planRound(state([a, b, c, weak("weak:d")]), facts({ retested: new Set(["weak:b"]) }))
    expect(plan.intents).toEqual([retest(a), retest(c)])
    expect(plan.resume).toEqual([])
    expect(plan.escalate).toEqual([])
  })

  it("resumes a retest intent that is already live", () => {
    const a = weak("weak:a", { state: "remediated" })
    const live = intent("retest", a, "open", "key-hygiene")
    const plan = planRound(state([a], [live]), facts())
    expect(plan.intents).toEqual([])
    expect(plan.resume).toEqual([live.id])
  })

  it("contributes nothing from stage D when stage C fires", () => {
    const a = weak("weak:a", { state: "remediated" })
    const plan = planRound(state([a, weak("weak:open"), weak("weak:none", { remediation: null })]), facts())
    expect(plan.intents).toEqual([retest(a)])
    expect(plan.escalate).toEqual([])
  })
})

describe("stage D: remediate", () => {
  it("orders by severity descending then id ascending", () => {
    const ws = [
      weak("weak:b", { severity: "low" }),
      weak("weak:c", { severity: "critical" }),
      weak("weak:a", { severity: "low" }),
      weak("weak:d", { severity: "high" }),
    ]
    const plan = planRound(state(ws), facts())
    expect(plan.intents.map((i) => i.weakness_id)).toEqual(["weak:c", "weak:d", "weak:a", "weak:b"])
    expect(plan.intents[0]).toEqual(remediate(ws[1] as Weakness))
  })

  it("escalates an open weakness no check reported in this run instead of remediating it, and withdraws its live intent", () => {
    const seen = weak("weak:seen")
    const stored = weak("weak:stored")
    const waiting = intent("fs-harden", stored, "awaiting_approval")
    const plan = planRound(state([seen, stored], [waiting]), facts({ confirmed: new Set(["weak:seen"]) }))
    expect(plan.intents).toEqual([remediate(seen)])
    expect(plan.resume).toEqual([])
    expect(plan.escalate).toEqual([
      { weakness_id: "weak:stored", reason: "no check reported this weakness in this run, so nothing is done on the stored record alone" },
    ])
    expect(plan.withdraw).toEqual([{ intent_id: waiting.id, reason: "weakness is no longer open" }])
  })

  it("resumes a live remediation intent, open or awaiting approval", () => {
    const a = weak("weak:a")
    const b = weak("weak:b")
    const c = weak("weak:c")
    const plan = planRound(state([a, b, c], [intent("fs-harden", a, "open"), intent("fs-harden", b, "awaiting_approval")]), facts())
    expect(plan.resume).toEqual([remediate(a).id, remediate(b).id])
    expect(plan.intents).toEqual([remediate(c)])
    expect(plan.withdraw).toEqual([])
  })

  it("escalates a null remediation and spent attempts", () => {
    const none = weak("weak:a", { remediation: null })
    const spent = weak("weak:b", { attempts: MAX_REMEDIATION_ATTEMPTS })
    const plan = planRound(state([none, spent]), facts())
    expect(plan.escalate).toEqual([
      { weakness_id: "weak:a", reason: "no remediation exists" },
      { weakness_id: "weak:b", reason: "remediation attempts spent" },
    ])
    expect(plan.intents).toEqual([])
  })

  const reason = "memory ledger integrity must be resolved before the key is rotated"
  for (const ledgerState of ["open", "escalated", "remediated"] as const) {
    it(`escalates rotation while a ledger-integrity weakness is ${ledgerState}`, () => {
      const rotate = weak("weak:r", { remediation: "rotate-memory-key", severity: "critical" })
      const ledger = weak("weak:l", { check: "ledger-integrity", remediation: null, state: ledgerState })
      const plan = planRound(state([rotate, ledger]), facts({ retested: new Set(["weak:l"]) }))
      expect(plan.escalate).toContainEqual({ weakness_id: "weak:r", reason })
      expect(plan.intents.some((i) => i.action === "rotate-memory-key")).toBe(false)
    })
  }

  const exposed =
    "the key is reported as tracked by git; remove it from git, then run 'nomark-secure defend rotate memory-key --exposure'"
  for (const trackedState of ["open", "escalated", "remediated"] as const) {
    it(`escalates a scheduled rotation, and withdraws its live intent, while the same key is reported tracked by git (${trackedState})`, () => {
      const rotate = weak("weak:r", { rule: "key-age", remediation: "rotate-memory-key", asset_ids: ["asset:key"] })
      const tracked = weak("weak:t", { rule: "key-tracked-by-git", remediation: null, severity: "critical", asset_ids: ["asset:key"], state: trackedState })
      const live = intent("rotate-memory-key", rotate, "awaiting_approval")
      const plan = planRound(state([rotate, tracked], [live]), facts({ retested: new Set(["weak:t"]) }))
      expect(plan.escalate).toContainEqual({ weakness_id: "weak:r", reason: exposed })
      expect(plan.intents.some((i) => i.action === "rotate-memory-key")).toBe(false)
      expect(plan.resume).toEqual([])
      expect(plan.withdraw).toEqual([{ intent_id: live.id, reason: "weakness is no longer open" }])
    })
  }

  it("still rotates when the tracked-by-git report is verified closed or names another key", () => {
    const rotate = weak("weak:r", { rule: "key-age", remediation: "rotate-memory-key", asset_ids: ["asset:key"] })
    const closed = weak("weak:t", { rule: "key-tracked-by-git", remediation: null, asset_ids: ["asset:key"], state: "verified" })
    const other = weak("weak:o", { rule: "key-tracked-by-git", remediation: null, asset_ids: ["asset:other"], state: "escalated" })
    const plan = planRound(state([rotate, closed, other]), facts())
    expect(plan.intents).toEqual([remediate(rotate)])
    expect(plan.escalate).toEqual([])
  })

  it("rotates once the ledger-integrity weakness is verified", () => {
    const rotate = weak("weak:r", { remediation: "rotate-memory-key" })
    const ledger = weak("weak:l", { check: "ledger-integrity", remediation: null, state: "verified" })
    const plan = planRound(state([rotate, ledger]), facts())
    expect(plan.intents).toEqual([remediate(rotate)])
    expect(plan.escalate).toEqual([])
  })
})

describe("withdrawals once the state is fresh", () => {
  const reason = "weakness is no longer open"

  it("withdraws a remediation intent whose weakness is gone or verified", () => {
    const gone = intent("fs-harden", weak("weak:gone"))
    const verified = weak("weak:v", { state: "verified" })
    const onVerified = intent("fs-harden", verified, "awaiting_approval")
    const plan = planRound(state([verified], [gone, onVerified]), facts())
    expect(plan.withdraw).toEqual([gone.id, onVerified.id].sort().map((intent_id) => ({ intent_id, reason })))
    expect(plan.intents).toEqual([])
    expect(plan.resume).toEqual([])
  })

  it("withdraws a remediation intent whose weakness this plan escalates", () => {
    const spent = weak("weak:s", { attempts: MAX_REMEDIATION_ATTEMPTS })
    const live = intent("fs-harden", spent, "awaiting_approval")
    const plan = planRound(state([spent], [live]), facts())
    expect(plan.escalate).toEqual([{ weakness_id: "weak:s", reason: "remediation attempts spent" }])
    expect(plan.withdraw).toEqual([{ intent_id: live.id, reason }])
    expect(plan.resume).toEqual([])
  })

  it("withdraws a remediation intent whose weakness changed remediation, and emits the new one", () => {
    const w = weak("weak:a", { remediation: "rotate-memory-key" })
    const old = intent("fs-harden", w)
    const plan = planRound(state([w], [old]), facts())
    expect(plan.withdraw).toEqual([{ intent_id: old.id, reason }])
    expect(plan.intents).toEqual([remediate(w)])
  })

  it("withdraws a retest intent whose weakness is no longer remediated", () => {
    const w = weak("weak:a", { state: "verified" })
    const live = intent("retest", w, "open", "key-hygiene")
    const plan = planRound(state([w], [live]), facts())
    expect(plan.withdraw).toEqual([{ intent_id: live.id, reason: "nothing to retest" }])
  })
})

describe("determinism", () => {
  it("returns deep-equal plans and does not mutate deep-frozen inputs", () => {
    const s = deepFreeze(
      state(
        [weak("weak:a", { severity: "low" }), weak("weak:b", { remediation: null }), weak("weak:c", { state: "verified" })],
        [intent("fs-harden", weak("weak:c"))],
      ),
    )
    const f = deepFreeze(facts())
    const first = planRound(s, f)
    expect(planRound(s, f)).toEqual(first)
    expect(first.intents).toHaveLength(1)
    expect(first.withdraw).toHaveLength(1)
    expect(first.escalate).toHaveLength(1)
  })
})

describe("goalsMet", () => {
  it("is true for an empty state", () => {
    expect(goalsMet(emptyState())).toBe(true)
  })

  it("is true when every weakness is verified and nothing is live", () => {
    expect(goalsMet(state([weak("weak:a", { state: "verified" })], [intent("fs-harden", weak("weak:a"), "applied")]))).toBe(true)
  })

  it("is false with an open weakness", () => {
    expect(goalsMet(state([weak("weak:a")]))).toBe(false)
  })

  it("is false with a live intent", () => {
    expect(goalsMet(state([], [intent("inventory", null, "awaiting_approval")]))).toBe(false)
  })

  it("is false with an escalated weakness", () => {
    expect(goalsMet(state([weak("weak:a", { state: "escalated" })]))).toBe(false)
  })
})
