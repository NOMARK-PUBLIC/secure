// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// F-074 SEC-US-011 — DLP-at-persistence-boundary goldens: same fail-open, loud
// contract as P1's redactForBoundary (redact/__tests__/boundary.test.cjs).

import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { afterEach, describe, expect, it } from "vitest"

import { compilePolicy } from "../../policy/compile.js"
import { CONSTITUTION } from "../../policy/constitution.js"
import type { CompiledPolicy, PolicyLevel } from "../../policy/types.js"
import { dlpForBoundary, dlpLedgerPath } from "../boundary.js"

const SSN = "123-45-6789"
const EMAIL = "jane.doe@example.com"

let workDir: string
afterEach(() => {
  if (workDir) rmSync(workDir, { recursive: true, force: true })
})

function mkWork(): string {
  workDir = mkdtempSync(join(tmpdir(), "sec-us-011-boundary-"))
  return workDir
}

describe("dlpForBoundary — fail-open, loud enforcement at persistence boundaries", () => {
  it("passes seeded PII through at the transcript boundary (no constitution cell), event logged, write succeeds", () => {
    const projectDir = mkWork()
    const text = `Customer contact: ${EMAIL}, SSN ${SSN}`
    const result = dlpForBoundary(text, "transcript", { projectDir })

    expect(result.allowed).toBe(true)
    expect(result.output).toBe(text) // default-allow: PII has no transcript cell
    expect(result.logged).toBe(true)
    expect(result.error).toBeUndefined()

    const ledgerPath = dlpLedgerPath(projectDir)
    expect(existsSync(ledgerPath)).toBe(true)
    const lines = readFileSync(ledgerPath, "utf8").trim().split("\n")
    expect(lines.length).toBeGreaterThan(0)
    for (const line of lines) {
      const rec = JSON.parse(line)
      expect(JSON.stringify(rec)).not.toContain(EMAIL)
      expect(JSON.stringify(rec)).not.toContain(SSN)
    }
  })

  it("redacts in place when policy resolves to redact, write succeeds", () => {
    const projectDir = mkWork()
    const orgLevel: PolicyLevel = {
      version: 1,
      level: "org",
      extends: "constitution",
      matrix: { transcript: { pii: "redact" } },
    }
    const policy: CompiledPolicy = compilePolicy([CONSTITUTION, orgLevel])
    const text = `SSN ${SSN}`
    const result = dlpForBoundary(text, "transcript", { projectDir, policy })

    expect(result.allowed).toBe(true)
    expect(result.output).not.toContain(SSN)
    expect(result.action).toBe("redact")
    expect(result.logged).toBe(true)
  })

  it("fail-open: a block verdict at a persistence boundary still lets the write proceed, loudly", () => {
    const projectDir = mkWork()
    const orgLevel: PolicyLevel = {
      version: 1,
      level: "org",
      extends: "constitution",
      matrix: { transcript: { pii: "block" } },
    }
    const policy: CompiledPolicy = compilePolicy([CONSTITUTION, orgLevel])
    const text = `SSN ${SSN}`
    const stderrSpy: string[] = []
    const originalWrite = process.stderr.write.bind(process.stderr)
    process.stderr.write = ((chunk: string) => {
      stderrSpy.push(String(chunk))
      return true
    }) as typeof process.stderr.write
    let result
    try {
      result = dlpForBoundary(text, "transcript", { projectDir, policy })
    } finally {
      process.stderr.write = originalWrite
    }

    expect(result.allowed).toBe(false)
    expect(result.action).toBe("block")
    expect(typeof result.output).toBe("string") // write is never blocked
    expect(result.output).not.toContain(SSN)
    expect(stderrSpy.some((l) => l.includes("BLOCK verdict"))).toBe(true)
  })

  it("never throws on a malformed policy — fail-open with original text returned", () => {
    const projectDir = mkWork()
    const brokenPolicy = { levels: [], matrix: null, provenance: {} } as unknown as CompiledPolicy
    const text = `SSN ${SSN}` // must contain a detectable span so the broken matrix is actually consulted
    const result = dlpForBoundary(text, "transcript", { projectDir, policy: brokenPolicy })

    expect(result.output).toBe(text)
    expect(result.allowed).toBe(true)
    expect(result.error).toBeDefined()
  })

  it("no-op on content with no findings — no event, write succeeds unchanged", () => {
    const projectDir = mkWork()
    const text = "Nothing sensitive here."
    const result = dlpForBoundary(text, "transcript", { projectDir })

    expect(result.output).toBe(text)
    expect(result.allowed).toBe(true)
    expect(result.logged).toBe(false)
    expect(existsSync(dlpLedgerPath(projectDir))).toBe(false)
  })
})
