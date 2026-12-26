// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// F-074 SEC-US-007 — MEASURED corpus: PII catch rate + benign FP rate.
// The rates are computed from a labelled corpus and printed to test output;
// the thresholds (>=95% catch, <3% FP) are the acceptance floor.

import { describe, expect, it } from "vitest"
import { defaultEngine } from "../default-engine"
import corpus from "./fixtures/pii-corpus.json"

const PII_CLASSES = new Set(["pii", "pci"])

function hasPiiHit(text: string): boolean {
  return defaultEngine.detect(text).matches.some((m) => PII_CLASSES.has(m.class))
}

describe("measured DLP corpus", () => {
  const positives = corpus.positives as string[]
  const benign = corpus.benign as string[]

  const caught = positives.filter(hasPiiHit).length
  const catchRate = caught / positives.length
  const falsePositives = benign.filter(hasPiiHit).length
  const fpRate = falsePositives / benign.length

  it(`PII catch rate >= 95% (measured)`, () => {
    // eslint-disable-next-line no-console
    console.log(
      `[SEC-US-007 corpus] PII catch rate = ${(catchRate * 100).toFixed(1)}% ` +
        `(${caught}/${positives.length} positives caught)`,
    )
    expect(catchRate).toBeGreaterThanOrEqual(0.95)
  })

  it(`benign false-positive rate < 3% (measured)`, () => {
    // eslint-disable-next-line no-console
    console.log(
      `[SEC-US-007 corpus] benign FP rate = ${(fpRate * 100).toFixed(1)}% ` +
        `(${falsePositives}/${benign.length} benign lines matched)`,
    )
    expect(fpRate).toBeLessThan(0.03)
  })

  it("corpus is non-trivial (>= 30 positives and >= 30 benign)", () => {
    expect(positives.length).toBeGreaterThanOrEqual(30)
    expect(benign.length).toBeGreaterThanOrEqual(30)
  })
})

// Regression — dogfood FPs from run 20260719-f074p2: 13-digit epoch-ms timestamps
// (session ids like manual-1783983644279) occasionally pass Luhn and were
// classified pci. Identifier-embedded digit runs and epoch-range 13-digit
// values must not match; genuine 13/16-digit PANs must still be caught.
describe("pci-card epoch/identifier false-positive suppression", () => {
  const pciHits = (text: string) =>
    defaultEngine.detect(text).matches.filter((m) => m.class === "pci").length

  it("does not flag session-id timestamps embedded in filenames", () => {
    expect(pciHits("[code-2026-07-13-manual-1783983644279.jsonl](2026-07-13-manual-1783983644279.jsonl)")).toBe(0)
  })

  it("does not flag bare epoch-ms values in JSON", () => {
    expect(pciHits('{"id":"code-2026-07-16-manual-1784181529684","ts":1784181529684}')).toBe(0)
  })

  it("still catches a 16-digit Luhn-valid PAN", () => {
    expect(pciHits("card 4242424242424242 charged")).toBe(1)
  })

  it("still catches a legacy 13-digit Visa PAN (outside the epoch range)", () => {
    expect(pciHits("legacy card 4222222222222 on file")).toBe(1)
  })
})
