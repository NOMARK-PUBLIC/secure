// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// The retester: a worker saying it fixed something closes nothing.
//
// Intent: close a remediated weakness only on a fresh run of the check that found it. "fixed"
// closes, "reproduced" reopens or escalates, and "inconclusive" does neither.
// Failure Mode: a check that throws, did not run, answers for another check, or looked only
// in part without judging this weakness's rule is "inconclusive", never "fixed". applyRetest
// throws DefendStateError for an unknown weakness or one that is not remediated.
// Validation: pnpm exec vitest run src/defend/__tests__/retest.test.ts
// Invariants: pure apart from the check it is handed; a retest only ever judges a
// remediation that was applied.

import { DefendStateError, leftUnjudged, reportedIds, setWeakness } from "./graph.js"
import { MAX_REMEDIATION_ATTEMPTS } from "./types.js"
import type { CheckContext, CheckId, CheckOutcome, DefendState, RetestVerdict, Weakness } from "./types.js"

export type RunCheck = (id: CheckId, ctx: CheckContext) => CheckOutcome

export function retestWeakness(
  weakness: Weakness,
  ctx: CheckContext,
  runCheck: RunCheck,
): { readonly verdict: RetestVerdict; readonly reason: string } {
  let outcome: CheckOutcome
  try {
    outcome = runCheck(weakness.check, ctx)
  } catch {
    return { verdict: "inconclusive", reason: "check threw" }
  }
  if (outcome.check !== weakness.check) return { verdict: "inconclusive", reason: "wrong check answered" }
  if (!outcome.ran) return { verdict: "inconclusive", reason: outcome.skipped ?? "check did not run" }
  if (reportedIds(ctx.state, outcome).includes(weakness.id)) return { verdict: "reproduced", reason: "still detected" }
  if (leftUnjudged(outcome, weakness.rule)) return { verdict: "inconclusive", reason: outcome.skipped ?? "rule not judged" }
  return { verdict: "fixed", reason: "no longer detected" }
}

export function applyRetest(state: DefendState, weaknessId: string, verdict: RetestVerdict): DefendState {
  const w = state.weaknesses.find((x) => x.id === weaknessId)
  if (w === undefined) throw new DefendStateError(`unknown weakness ${weaknessId}`)
  if (w.state !== "remediated") throw new DefendStateError(`weakness ${weaknessId} is ${w.state}, not remediated`)
  if (verdict === "inconclusive") return state
  // The attempts bound a remediation that does not work. One that a retest confirmed did, so a later return starts a new count.
  if (verdict === "fixed") return setWeakness(state, weaknessId, { state: "verified", attempts: 0 })
  const regressions = w.regressions + 1
  if (w.remediation !== null && w.attempts < MAX_REMEDIATION_ATTEMPTS) return setWeakness(state, weaknessId, { state: "open", regressions })
  return setWeakness(state, weaknessId, {
    state: "escalated",
    regressions,
    escalation: `remediation attempted ${w.attempts} time(s); the weakness still reproduces`,
  })
}
