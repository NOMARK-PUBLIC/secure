// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// F-074 SEC-US-007 — detector contract + default engine tests.
// Deep-imports the dlp/detect sources directly (SEC-US-008 owns the package
// barrel export wiring; this story must not touch src/index.ts).

import { describe, expect, it } from "vitest"
import { createDefaultEngine, DEFAULT_ENGINE_VERSION, defaultEngine } from "../default-engine"
import type { Detector } from "../types"

function assertContract(d: Detector): void {
  expect(typeof d.id).toBe("string")
  expect(d.id.length).toBeGreaterThan(0)
  expect(typeof d.version).toBe("string")
  expect(d.version.length).toBeGreaterThan(0)
  expect(Array.isArray(d.classes)).toBe(true)
  expect(d.classes.length).toBeGreaterThan(0)
  expect(typeof d.boundary).toBe("string")
  expect(typeof d.detect).toBe("function")
}

describe("detector contract", () => {
  it("default engine satisfies { id, version, classes, boundary, detect }", () => {
    assertContract(defaultEngine)
    expect(defaultEngine.version).toBe(DEFAULT_ENGINE_VERSION)
  })

  it("default engine boundary is local (never sends content off-box)", () => {
    expect(defaultEngine.boundary).toBe("local")
  })

  it("covers PII + enterprise-sensitive + custom classes", () => {
    // PII + payment (pci) are the measured classes; enterprise/custom classes
    // (internal, confidential) prove the engine spans beyond PII.
    expect(defaultEngine.classes).toContain("pii")
    expect(defaultEngine.classes).toContain("pci")
    expect(defaultEngine.classes).toContain("internal")
    expect(defaultEngine.classes).toContain("confidential")
  })
})

describe("default engine detect()", () => {
  it("detects an email as pii with a content-free span hash", () => {
    const r = defaultEngine.detect("write to alice@example.com please")
    expect(r.blocked).toBe(false)
    expect(r.detector).toBe(defaultEngine.id)
    expect(r.version).toBe(defaultEngine.version)
    const emailHits = r.matches.filter((m) => m.class === "pii")
    expect(emailHits.length).toBeGreaterThanOrEqual(1)
    const hit = emailHits[0]!
    // positions are returned (needed for redaction) but no plaintext value
    expect(hit.start).toBeGreaterThanOrEqual(0)
    expect(hit.end).toBeGreaterThan(hit.start)
    expect(hit).not.toHaveProperty("value")
    expect(hit.span_hash).toMatch(/^[0-9a-f]{64}$/)
  })

  it("classifies a Luhn-valid card as pci and rejects a Luhn-invalid 16-digit run", () => {
    const good = defaultEngine.detect("card 4111111111111111 on file")
    expect(good.matches.some((m) => m.class === "pci")).toBe(true)
    const bad = defaultEngine.detect("token 4111111111111112 issued")
    expect(bad.matches.some((m) => m.class === "pci")).toBe(false)
  })

  it("returns no matches on benign prose", () => {
    const r = defaultEngine.detect("The quarterly report is due next Friday.")
    expect(r.matches).toEqual([])
  })

  it("returns overlap-free matches sorted by start", () => {
    const r = defaultEngine.detect("email bob@company.com and ip 10.0.0.5 here")
    let lastEnd = -1
    for (const m of r.matches) {
      expect(m.start).toBeGreaterThanOrEqual(lastEnd)
      lastEnd = m.end
    }
    expect(r.matches.length).toBeGreaterThanOrEqual(2)
  })

  it("is fail-safe on non-string input", () => {
    // @ts-expect-error deliberate wrong type at the trust boundary
    const r = defaultEngine.detect(undefined)
    expect(r.matches).toEqual([])
    expect(r.blocked).toBe(false)
  })

  it("respects a boundary policy block on its own boundary (recursive property)", () => {
    const r = defaultEngine.detect("alice@example.com", {
      isBoundaryAllowed: (b) => b !== "local",
    })
    expect(r.blocked).toBe(true)
    expect(r.matches).toEqual([])
  })

  it("createDefaultEngine yields an independent instance with the same contract", () => {
    const e = createDefaultEngine()
    assertContract(e)
    expect(e.id).toBe(defaultEngine.id)
  })
})

describe("default engine latency (offline, sub-100ms)", () => {
  it("scans a ~4KB payload in under 100ms", () => {
    const payload =
      "lorem ipsum contact alice@example.com dolor 10.0.0.1 sit amet 415-555-2671. ".repeat(55) // ~4.1KB
    const t0 = process.hrtime.bigint()
    const r = defaultEngine.detect(payload)
    const elapsedMs = Number(process.hrtime.bigint() - t0) / 1e6
    expect(r.matches.length).toBeGreaterThan(0)
    expect(elapsedMs).toBeLessThan(100)
  })
})
