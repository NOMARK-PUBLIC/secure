// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest"
import { DefendStateError, applyCheckOutcome, assetId, emptyState, setWeakness, weaknessId } from "../graph.js"
import { applyRetest, retestWeakness } from "../retest.js"
import type { RunCheck } from "../retest.js"
import type { CheckContext, CheckId, CheckOutcome, DefendState, Finding, Weakness } from "../types.js"

const T0 = "2026-12-01T00:00:00.000Z"
const KEY = ".nomark/private/memory.key"
const OTHER = ".nomark/private/other.key"
const KEY_ID = assetId("key", KEY)
const OTHER_ID = assetId("key", OTHER)

function deepFreeze<T>(value: T): T {
  if (typeof value === "object" && value !== null && !Object.isFrozen(value)) {
    Object.freeze(value)
    for (const v of Object.values(value)) deepFreeze(v)
  }
  return value
}

function weakness(patch: Partial<Weakness> = {}): Weakness {
  return {
    id: weaknessId("key-hygiene", "key-file-mode", [KEY_ID]),
    check: "key-hygiene",
    rule: "key-file-mode",
    severity: "high",
    asset_ids: [KEY_ID],
    summary: "key file mode too open",
    remediation: "fs-harden",
    escalation: null,
    state: "remediated",
    attempts: 1,
    regressions: 0,
    first_seen: T0,
    last_seen: T0,
    ...patch,
  }
}

function stateWith(...weaknesses: Weakness[]): DefendState {
  return deepFreeze({
    ...emptyState(),
    assets: [
      { kind: "key", key: KEY, attrs: { mode: 0o644 }, id: KEY_ID, first_seen: T0, last_seen: T0 },
      { kind: "key", key: OTHER, attrs: { mode: 0o600 }, id: OTHER_ID, first_seen: T0, last_seen: T0 },
    ],
    weaknesses,
  })
}

function ctx(state: DefendState = stateWith()): CheckContext {
  return deepFreeze({ root: "/estate", state, now: new Date(T0), maxKeyAgeDays: 90, advisoriesPath: null })
}

function finding(patch: Partial<Finding> = {}): Finding {
  return {
    check: "key-hygiene",
    rule: "key-file-mode",
    severity: "high",
    asset_keys: [KEY],
    summary: "key file mode too open",
    remediation: "fs-harden",
    escalation: null,
    ...patch,
  }
}

function outcome(patch: Partial<CheckOutcome> = {}): CheckOutcome {
  return { check: "key-hygiene", ran: true, findings: [], skipped: null, ...patch }
}

function answering(o: CheckOutcome): RunCheck {
  return (): CheckOutcome => o
}

describe("retestWeakness", () => {
  it("passes weakness.check and the same ctx to runCheck", () => {
    const c = ctx()
    const calls: { readonly id: CheckId; readonly ctx: CheckContext }[] = []
    retestWeakness(weakness(), c, (id, given) => {
      calls.push({ id, ctx: given })
      return outcome()
    })
    expect(calls).toHaveLength(1)
    expect(calls[0]?.id).toBe("key-hygiene")
    expect(calls[0]?.ctx).toBe(c)
  })

  it("is inconclusive when the check throws", () => {
    const r = retestWeakness(weakness(), ctx(), () => {
      throw new Error("boom with secret-ish detail")
    })
    expect(r).toEqual({ verdict: "inconclusive", reason: "check threw" })
  })

  it("is inconclusive when a different check answers", () => {
    const r = retestWeakness(weakness(), ctx(), answering(outcome({ check: "advisories" })))
    expect(r).toEqual({ verdict: "inconclusive", reason: "wrong check answered" })
  })

  it("is inconclusive when the check did not run, with its reason or a default", () => {
    expect(retestWeakness(weakness(), ctx(), answering(outcome({ ran: false, skipped: "no key dir" })))).toEqual({
      verdict: "inconclusive",
      reason: "no key dir",
    })
    expect(retestWeakness(weakness(), ctx(), answering(outcome({ ran: false })))).toEqual({
      verdict: "inconclusive",
      reason: "check did not run",
    })
  })

  it("is reproduced when a finding on the same asset, reported by key, matches the weakness id", () => {
    const r = retestWeakness(weakness(), ctx(), answering(outcome({ findings: [finding()] })))
    expect(r).toEqual({ verdict: "reproduced", reason: "still detected" })
  })

  it("is reproduced even when part of the check was skipped", () => {
    const r = retestWeakness(weakness(), ctx(), answering(outcome({ findings: [finding()], skipped: "one dir unreadable" })))
    expect(r.verdict).toBe("reproduced")
  })

  it("does not treat the same rule on a different asset as a reproduction", () => {
    const r = retestWeakness(weakness(), ctx(), answering(outcome({ findings: [finding({ asset_keys: [OTHER] })] })))
    expect(r).toEqual({ verdict: "fixed", reason: "no longer detected" })
  })

  it("is inconclusive when part of the check could not look and nothing matched", () => {
    const r = retestWeakness(weakness(), ctx(), answering(outcome({ skipped: "one dir unreadable" })))
    expect(r).toEqual({ verdict: "inconclusive", reason: "one dir unreadable" })
  })

  it("is fixed when the full check ran and nothing matched", () => {
    const r = retestWeakness(weakness(), ctx(), answering(outcome({ findings: [finding({ rule: "key-age" })] })))
    expect(r).toEqual({ verdict: "fixed", reason: "no longer detected" })
  })
})

describe("applyRetest", () => {
  it("fixed -> verified", () => {
    const w = weakness()
    const next = applyRetest(stateWith(w), w.id, "fixed")
    expect(next.weaknesses[0]?.state).toBe("verified")
  })

  it("fixed clears the attempts, so a weakness that returns after each verified fix can be remediated again", () => {
    const first = weakness({ state: "open", attempts: 0 })
    let s: DefendState = stateWith(first)
    for (let cycle = 0; cycle < 3; cycle++) {
      expect(s.weaknesses[0]).toMatchObject({ state: "open", attempts: 0, regressions: cycle })
      s = setWeakness(s, first.id, { state: "remediated", attempts: (s.weaknesses[0]?.attempts ?? 0) + 1 })
      s = applyRetest(s, first.id, "fixed")
      expect(s.weaknesses[0]).toMatchObject({ state: "verified", attempts: 0 })
      s = applyCheckOutcome(s, outcome({ findings: [finding()] }), T0)
    }
  })

  it("reproduced with attempts left -> open with one regression", () => {
    const w = weakness({ attempts: 1 })
    const next = applyRetest(stateWith(w), w.id, "reproduced")
    expect(next.weaknesses[0]).toMatchObject({ state: "open", regressions: 1, attempts: 1, escalation: null })
  })

  it("reproduced with attempts spent -> escalated with the reason", () => {
    const w = weakness({ attempts: 2 })
    const next = applyRetest(stateWith(w), w.id, "reproduced")
    expect(next.weaknesses[0]).toMatchObject({
      state: "escalated",
      regressions: 1,
      escalation: "remediation attempted 2 time(s); the weakness still reproduces",
    })
  })

  it("reproduced with no remediation -> escalated", () => {
    const w = weakness({ remediation: null, attempts: 1 })
    const next = applyRetest(stateWith(w), w.id, "reproduced")
    expect(next.weaknesses[0]).toMatchObject({
      state: "escalated",
      regressions: 1,
      escalation: "remediation attempted 1 time(s); the weakness still reproduces",
    })
  })

  it("inconclusive returns the identical state", () => {
    const w = weakness()
    const s = stateWith(w)
    expect(applyRetest(s, w.id, "inconclusive")).toBe(s)
  })

  it("throws for an unknown weakness", () => {
    expect(() => applyRetest(stateWith(weakness()), "weak:nope", "fixed")).toThrow(DefendStateError)
    expect(() => applyRetest(stateWith(weakness()), "weak:nope", "inconclusive")).toThrow(DefendStateError)
  })

  it("throws for a weakness that is not remediated", () => {
    const w = weakness({ state: "open" })
    expect(() => applyRetest(stateWith(w), w.id, "fixed")).toThrow(DefendStateError)
    expect(() => applyRetest(stateWith(w), w.id, "inconclusive")).toThrow(DefendStateError)
  })

  it("never mutates its input", () => {
    const w = weakness({ attempts: 2 })
    const s = stateWith(w, weakness({ id: "weak:other", state: "open" }))
    const before = JSON.stringify(s)
    expect(() => applyRetest(s, w.id, "fixed")).not.toThrow()
    expect(() => applyRetest(s, w.id, "reproduced")).not.toThrow()
    expect(JSON.stringify(s)).toBe(before)
  })
})
