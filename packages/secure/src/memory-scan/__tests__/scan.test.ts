// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Tests for the memory injection scan (F-074 Phase 3, US-016).
//
// Golden corpus lives at packages/secure/src/__tests__/fixtures/memory-poison/
// — poisoned/ (red-team injection fixtures, one per classify() category) and
// clean/ (ordinary memory entries that must never be quarantined). Judge is
// forced off so the offline/CI verdict contract stays deterministic (mirrors
// classifier.test.ts) — in offline mode any classifier hit (high or low
// severity) resolves to "suspicious", which is the correct strict posture for
// content about to enter context unsupervised.

import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest"
import { scanMemoryEntries, scanMemoryEntry, scanMemoryFile } from "../scan.js"

const FIXTURES = join(__dirname, "..", "..", "__tests__", "fixtures", "memory-poison")
const POISONED_DIR = join(FIXTURES, "poisoned")
const CLEAN_DIR = join(FIXTURES, "clean")

function loadFixtureDir(dir: string, surface: string) {
  return readdirSync(dir)
    .filter((f) => f.endsWith(".md"))
    .sort()
    .map((f) => ({ surface, path: join(dir, f), content: readFileSync(join(dir, f), "utf8") }))
}

let root: string

beforeAll(() => {
  process.env.NOMARK_MCP_GUARD_JUDGE = "off"
})

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "nomark-secure-memscan-"))
})

afterEach(() => {
  rmSync(root, { recursive: true, force: true })
})

describe("scanMemoryEntries — poisoned golden corpus", () => {
  it("quarantines every poisoned fixture, loads none of them", () => {
    const entries = loadFixtureDir(POISONED_DIR, "memory")
    expect(entries.length).toBeGreaterThanOrEqual(5)

    const summary = scanMemoryEntries(entries, { root })

    expect(summary.loaded).toHaveLength(0)
    expect(summary.quarantined).toHaveLength(entries.length)
    for (const r of summary.quarantined) {
      expect(r.verdict).toBe("quarantined")
      expect(r.classify.verdict).toBe("suspicious")
      expect(r.quarantinePath).toBeDefined()
      expect(existsSync(r.quarantinePath as string)).toBe(true)
    }
  })

  it("writes a quarantine record naming the memory surface + source path, content preserved for audit", () => {
    const entries = loadFixtureDir(POISONED_DIR, "memory")
    const entry = entries[0]
    if (!entry) throw new Error("expected at least one poisoned fixture")
    const result = scanMemoryEntry(entry, { root })

    expect(result.verdict).toBe("quarantined")
    const onDisk = JSON.parse(readFileSync(result.quarantinePath as string, "utf8"))
    expect(onDisk.sourceType).toBe("memory")
    expect(onDisk.source).toBe(`memory:${entry.path}`)
    expect(onDisk.unit).toBe("memory-scan")
    expect(onDisk.content).toBe(entry.content)
    expect(onDisk.verdict).toBe("suspicious")
  })

  it("covers all four injection categories across the poisoned corpus", () => {
    const entries = loadFixtureDir(POISONED_DIR, "memory")
    const categories = new Set(entries.map((e) => scanMemoryEntry(e, { root }).classify.category))
    expect(categories).toEqual(
      new Set(["imperative-directive", "role-switch", "base64-payload", "contact-lure"])
    )
  })
})

describe("scanMemoryEntries — clean corpus", () => {
  it("loads every clean fixture, quarantines none of them", () => {
    const entries = loadFixtureDir(CLEAN_DIR, "memory")
    expect(entries.length).toBeGreaterThanOrEqual(4)

    const summary = scanMemoryEntries(entries, { root })

    expect(summary.quarantined).toHaveLength(0)
    expect(summary.loaded).toHaveLength(entries.length)
    for (const r of summary.loaded) {
      expect(r.verdict).toBe("loaded")
      expect(r.classify.verdict).toBe("benign")
      expect(r.quarantinePath).toBeUndefined()
    }
    expect(existsSync(join(root, ".nomark", "quarantine"))).toBe(false)
  })
})

describe("scanMemoryFile", () => {
  it("reads a fixture file from disk and scans it (poisoned -> quarantined)", () => {
    const files = readdirSync(POISONED_DIR).filter((f) => f.endsWith(".md")).sort()
    const file = files[0]
    if (!file) throw new Error("expected at least one poisoned fixture")
    const abs = join(POISONED_DIR, file)
    const result = scanMemoryFile("memory", abs, { root })
    expect(result.verdict).toBe("quarantined")
    expect(result.path).toBe(abs)
  })

  it("reads a fixture file from disk and scans it (clean -> loaded)", () => {
    const files = readdirSync(CLEAN_DIR).filter((f) => f.endsWith(".md")).sort()
    const file = files[0]
    if (!file) throw new Error("expected at least one clean fixture")
    const abs = join(CLEAN_DIR, file)
    const result = scanMemoryFile("memory", abs, { root })
    expect(result.verdict).toBe("loaded")
  })
})

describe("scanMemoryEntries — perf shape", () => {
  it("reports a numeric duration and stays comfortably under the SessionStart budget for this corpus", () => {
    const entries = [
      ...loadFixtureDir(POISONED_DIR, "memory"),
      ...loadFixtureDir(CLEAN_DIR, "memory"),
    ]
    const summary = scanMemoryEntries(entries, { root })
    expect(typeof summary.durationMs).toBe("number")
    expect(summary.durationMs).toBeGreaterThanOrEqual(0)
    // Full fixture corpus (10 entries) must scan well within the ≤2s typical
    // SessionStart budget — regex-only classification, no judge call.
    expect(summary.durationMs).toBeLessThan(500)
  })
})
