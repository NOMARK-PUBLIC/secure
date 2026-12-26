// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

import { afterEach, beforeEach, describe, expect, it } from "vitest"

import { ATTRIBUTION_FILE, computeKeyId, stampAttribution } from "../attribution.js"
import { verifyAttribution, verifyPortfolio } from "../verify.js"

let root: string

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "nomark-sync-verify-"))
})

afterEach(() => {
  rmSync(root, { recursive: true, force: true })
})

function fixtureProject(name: string): string {
  const dir = join(root, "projects", name)
  mkdirSync(dir, { recursive: true })
  return dir
}

describe("sync-boundary verification (SEC-US-018)", () => {
  it("computeKeyId is deterministic and content-free (no repo string embedded verbatim)", () => {
    const a = computeKeyId("git@github.com:nomark-ai/nomark-mono.git")
    const b = computeKeyId("git@github.com:nomark-ai/nomark-mono.git")
    const c = computeKeyId("git@github.com:other/other.git")
    expect(a).toBe(b)
    expect(a).not.toBe(c)
    expect(a.startsWith("key:")).toBe(true)
    expect(a).not.toContain("nomark-mono")
  })

  it("stampAttribution writes {repo, key_id} + a hash manifest of every synced file", () => {
    const dest = fixtureProject("good-repo")
    writeFileSync(join(dest, "graph.json"), JSON.stringify({ nodes: [] }))
    writeFileSync(join(dest, "progress.json"), JSON.stringify({ stories: [] }))

    const attribution = stampAttribution(dest, "git@github.com:nomark-ai/nomark-mono.git")

    expect(attribution.repo).toBe("git@github.com:nomark-ai/nomark-mono.git")
    expect(attribution.key_id).toMatch(/^key:[0-9a-f]{16}$/)
    expect(Object.keys(attribution.files).sort()).toEqual(["graph.json", "progress.json"])
    // Content-free: the sidecar carries hashes, not the source content.
    expect(JSON.stringify(attribution)).not.toContain("nodes")
  })

  it("verify accepts a freshly stamped project — good entry accepted with attribution field", () => {
    const dest = fixtureProject("good-repo")
    writeFileSync(join(dest, "graph.json"), "{}")
    stampAttribution(dest, "origin-a")

    const result = verifyAttribution(dest)
    expect(result.verified).toBe(true)
    expect(result.repo).toBe("origin-a")
    expect(result.checked).toBe(1)
    expect(result.failed).toEqual([])
  })

  it("verify rejects a project with no attribution sidecar at all", () => {
    const dest = fixtureProject("no-attribution")
    writeFileSync(join(dest, "graph.json"), "{}")

    const result = verifyAttribution(dest)
    expect(result.verified).toBe(false)
    expect(result.reason).toMatch(/missing/i)
    expect(result.repo).toBeNull()
  })

  it("verify rejects tampered content and still names the origin repo — bad entry rejected with origin named", () => {
    const dest = fixtureProject("bad-repo")
    writeFileSync(join(dest, "graph.json"), "original content")
    stampAttribution(dest, "origin-b")

    // Tamper with the synced content after attribution was stamped.
    writeFileSync(join(dest, "graph.json"), "tampered content")

    const result = verifyAttribution(dest)
    expect(result.verified).toBe(false)
    expect(result.repo).toBe("origin-b")
    expect(result.reason).toMatch(/hash mismatch/i)
    expect(result.failed).toEqual(["graph.json"])
  })

  it("verify rejects an attribution sidecar missing key_id", () => {
    const dest = fixtureProject("no-key-id")
    writeFileSync(join(dest, "graph.json"), "{}")
    writeFileSync(
      join(dest, ATTRIBUTION_FILE),
      JSON.stringify({ repo: "origin-c", synced_at: new Date().toISOString(), files: {} })
    )

    const result = verifyAttribution(dest)
    expect(result.verified).toBe(false)
    expect(result.repo).toBe("origin-c")
    expect(result.reason).toMatch(/key_id/i)
  })

  it("verifyPortfolio proves both directions against a fixture portfolio: good accepted, bad rejected with origin named", () => {
    const good = fixtureProject("good-repo")
    writeFileSync(join(good, "graph.json"), "content-a")
    stampAttribution(good, "origin-good")

    const bad = fixtureProject("bad-repo")
    writeFileSync(join(bad, "graph.json"), "content-b")
    stampAttribution(bad, "origin-bad")
    writeFileSync(join(bad, "graph.json"), "content-b-tampered")

    const results = verifyPortfolio(join(root, "projects"))
    const goodResult = results["good-repo"]
    const badResult = results["bad-repo"]
    if (!goodResult || !badResult) throw new Error("expected both fixture projects in verifyPortfolio results")

    expect(goodResult.verified).toBe(true)
    expect(goodResult.repo).toBe("origin-good")

    expect(badResult.verified).toBe(false)
    expect(badResult.repo).toBe("origin-bad")
    expect(badResult.reason).toMatch(/hash mismatch/i)
  })

  it("verifyPortfolio on a missing/empty portfolio dir returns no results (not a throw)", () => {
    expect(verifyPortfolio(join(root, "does-not-exist"))).toEqual({})
  })
})
