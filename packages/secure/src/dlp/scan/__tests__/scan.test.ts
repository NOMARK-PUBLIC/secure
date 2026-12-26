// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// F-074 SEC-US-011 — repo-wide DLP scan surface goldens.

import { join } from "node:path"
import { describe, expect, it } from "vitest"
import { scanDir } from "../scan.js"

const FIXTURES = join(__dirname, "fixtures")

describe("scanDir", () => {
  it("reports zero findings on a clean fixture dir", () => {
    const report = scanDir(join(FIXTURES, "clean"))
    expect(report.scanned).toBeGreaterThan(0)
    expect(report.filesWithFindings).toBe(0)
    expect(report.findings).toHaveLength(0)
    expect(report.countsByClass).toEqual({})
  })

  it("reports per-class findings on a seeded fixture dir, content-free", () => {
    const report = scanDir(join(FIXTURES, "seeded"))
    expect(report.filesWithFindings).toBeGreaterThan(0)
    expect(report.findings.length).toBeGreaterThan(0)
    expect(report.countsByClass.pii).toBeGreaterThanOrEqual(2) // ssn + email

    // Content-free: findings carry span_hash only, never the matched plaintext.
    for (const f of report.findings) {
      expect(f).not.toHaveProperty("value")
      expect(f).not.toHaveProperty("text")
      expect(typeof f.span_hash).toBe("string")
      expect(f.span_hash.length).toBeGreaterThan(0)
    }
  })

  it("scans a single file", () => {
    const report = scanDir(join(FIXTURES, "seeded", "record.txt"))
    expect(report.scanned).toBe(1)
    expect(report.filesWithFindings).toBe(1)
  })
})
