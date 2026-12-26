// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// F-074 SEC-US-010 — session-scoped tokenization vault tests.

import { execFileSync } from "node:child_process"
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { afterEach, beforeEach, describe, expect, it } from "vitest"
import { createVault } from "../vault"

let root: string

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "nomark-secure-vault-"))
})

afterEach(() => {
  rmSync(root, { recursive: true, force: true })
})

describe("createVault", () => {
  it("resolves the vault path under <root>/.nomark/private/dlp-tokenize/<sessionId>.json", () => {
    const vault = createVault({ root, sessionId: "sess-1" })
    expect(vault.path).toBe(join(root, ".nomark", "private", "dlp-tokenize", "sess-1.json"))
    expect(vault.sessionId).toBe("sess-1")
  })

  it("generates a random sessionId when none is supplied", () => {
    const a = createVault({ root })
    const b = createVault({ root })
    expect(a.sessionId).not.toBe(b.sessionId)
  })

  it("persists the placeholder mapping to disk on add()", () => {
    const vault = createVault({ root, sessionId: "sess-2" })
    const placeholder = vault.add("email", "alice@example.com")
    expect(placeholder).toBe("[PII:email:1]")
    expect(existsSync(vault.path)).toBe(true)
    const onDisk = JSON.parse(readFileSync(vault.path, "utf8"))
    expect(onDisk[placeholder]).toBe("alice@example.com")
  })

  it("reuses the same placeholder for an identical (category, value) pair", () => {
    const vault = createVault({ root, sessionId: "sess-3" })
    const a = vault.add("email", "alice@example.com")
    const b = vault.add("email", "alice@example.com")
    expect(a).toBe(b)
    expect(a).toBe("[PII:email:1]")
  })

  it("increments the per-category counter for distinct values", () => {
    const vault = createVault({ root, sessionId: "sess-4" })
    const a = vault.add("email", "alice@example.com")
    const b = vault.add("email", "bob@example.com")
    expect(a).toBe("[PII:email:1]")
    expect(b).toBe("[PII:email:2]")
  })

  it("resolve() returns the plaintext for a known placeholder and undefined otherwise", () => {
    const vault = createVault({ root, sessionId: "sess-5" })
    const placeholder = vault.add("email", "alice@example.com")
    expect(vault.resolve(placeholder)).toBe("alice@example.com")
    expect(vault.resolve("[PII:email:99]")).toBeUndefined()
  })

  it("teardown() deletes the on-disk vault file", () => {
    const vault = createVault({ root, sessionId: "sess-6" })
    vault.add("email", "alice@example.com")
    expect(existsSync(vault.path)).toBe(true)
    vault.teardown()
    expect(existsSync(vault.path)).toBe(false)
  })

  it("teardown() clears in-memory resolution too", () => {
    const vault = createVault({ root, sessionId: "sess-7" })
    const placeholder = vault.add("email", "alice@example.com")
    vault.teardown()
    expect(vault.resolve(placeholder)).toBeUndefined()
  })

  it("add() after teardown() throws — no new plaintext may enter a torn-down vault", () => {
    const vault = createVault({ root, sessionId: "sess-8" })
    vault.teardown()
    expect(() => vault.add("email", "alice@example.com")).toThrow()
  })
})

describe(".nomark/private/ gitignore coverage", () => {
  it("git check-ignore confirms the vault directory is excluded from version control", () => {
    // Runs against the real repo root (not the tmp `root`), matching the AC
    // verification command literally: `git check-ignore .nomark/private/`.
    const repoRoot = execFileSync("git", ["rev-parse", "--show-toplevel"], { encoding: "utf8" }).trim()
    const out = execFileSync("git", ["check-ignore", ".nomark/private/"], { cwd: repoRoot, encoding: "utf8" })
    expect(out.trim()).toBe(".nomark/private/")
  })
})
