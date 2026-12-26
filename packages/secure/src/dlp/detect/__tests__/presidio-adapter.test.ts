// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// F-074 SEC-US-007 — Presidio reference adapter + recursive-boundary property.
//
// The recursive property: an adapter that would send content off-box declares
// its own boundary (`vendor:presidio-cloud`). The SAME policy that governs data
// classes governs the adapter's boundary — so a policy block on that boundary
// prevents the adapter from running, and NO content reaches the transport.
// No detector can exfiltrate what the policy protects.

import { describe, expect, it, vi } from "vitest"
import { createPresidioAdapter, PRESIDIO_BOUNDARY } from "../presidio-adapter"
import type { PresidioTransport } from "../presidio-adapter"

const SAMPLE_PII = "patient jane.roe@clinic.org ssn 123-45-6789"

function spyTransport(): PresidioTransport & { calls: string[] } {
  const calls: string[] = []
  const fn: PresidioTransport = (text: string) => {
    calls.push(text)
    return [{ class: "pii", start: 8, end: 27 }]
  }
  return Object.assign(fn, { calls })
}

describe("presidio adapter — contract", () => {
  it("declares its own off-box boundary", () => {
    const a = createPresidioAdapter({ transport: spyTransport() })
    expect(a.boundary).toBe(PRESIDIO_BOUNDARY)
    expect(a.boundary).toBe("vendor:presidio-cloud")
    expect(a.id).toContain("presidio")
    expect(a.classes.length).toBeGreaterThan(0)
  })
})

describe("recursive boundary property", () => {
  it("a policy block on vendor:presidio-cloud prevents use — transport never called", () => {
    const transport = spyTransport()
    const a = createPresidioAdapter({ transport })
    const r = a.detect(SAMPLE_PII, {
      isBoundaryAllowed: (b) => b !== "vendor:presidio-cloud",
    })
    expect(r.blocked).toBe(true)
    expect(r.matches).toEqual([])
    expect(transport.calls.length).toBe(0) // no content left the box
  })

  it("blocks even when the block is expressed as an allowlist that omits the boundary", () => {
    const transport = spyTransport()
    const a = createPresidioAdapter({ transport })
    const allowOnlyLocal = (b: string): boolean => b === "local"
    const r = a.detect(SAMPLE_PII, { isBoundaryAllowed: allowOnlyLocal })
    expect(r.blocked).toBe(true)
    expect(transport.calls.length).toBe(0)
  })

  it("when the boundary is allowed, the transport runs and matches carry content-free hashes", () => {
    const transport = spyTransport()
    const a = createPresidioAdapter({ transport })
    const r = a.detect(SAMPLE_PII, { isBoundaryAllowed: () => true })
    expect(r.blocked).toBe(false)
    expect(transport.calls.length).toBe(1)
    expect(r.matches.length).toBe(1)
    const m = r.matches[0]!
    expect(m.class).toBe("pii")
    expect(m.detector).toBe(a.id)
    expect(m).not.toHaveProperty("value")
    expect(m.span_hash).toMatch(/^[0-9a-f]{64}$/)
  })

  it("defaults to allowed when no boundary gate is supplied (gate is opt-in enforcement)", () => {
    const transport = spyTransport()
    const a = createPresidioAdapter({ transport })
    const r = a.detect(SAMPLE_PII)
    expect(r.blocked).toBe(false)
    expect(transport.calls.length).toBe(1)
  })

  it("fails closed: a throwing transport yields no matches and never leaks", () => {
    const throwing = vi.fn(() => {
      throw new Error("cloud unreachable")
    }) as unknown as PresidioTransport
    const a = createPresidioAdapter({ transport: throwing })
    const r = a.detect(SAMPLE_PII, { isBoundaryAllowed: () => true })
    expect(r.matches).toEqual([])
    expect(r.blocked).toBe(false)
    expect(r.error).toBeDefined()
  })
})
