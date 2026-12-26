// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// F-074 SEC-US-010 — reversible tokenization round-trip property tests.

import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { afterEach, beforeEach, describe, expect, it } from "vitest"
import { createVault } from "../vault"
import { detokenize, tokenize } from "../tokenize"

let root: string

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "nomark-secure-tok-"))
})

afterEach(() => {
  rmSync(root, { recursive: true, force: true })
})

describe("tokenize", () => {
  it("replaces an email with a [PII:email:1] placeholder", () => {
    const vault = createVault({ root })
    const result = tokenize("contact alice@example.com for details", vault)
    expect(result.tokenized).toBe(true)
    expect(result.text).toBe("contact [PII:email:1] for details")
    expect(result.matches).toEqual([{ category: "email", placeholder: "[PII:email:1]" }])
  })

  it("returns tokenized:false and the original text when nothing matches", () => {
    const vault = createVault({ root })
    const result = tokenize("no PII in this sentence", vault)
    expect(result.tokenized).toBe(false)
    expect(result.text).toBe("no PII in this sentence")
    expect(result.matches).toEqual([])
  })

  it("assigns distinct incrementing placeholders to distinct emails in one call", () => {
    const vault = createVault({ root })
    const result = tokenize("alice@example.com and bob@example.com", vault)
    expect(result.text).toBe("[PII:email:1] and [PII:email:2]")
  })

  it("reuses the same placeholder for a repeated email in one call", () => {
    const vault = createVault({ root })
    const result = tokenize("alice@example.com ... alice@example.com again", vault)
    expect(result.text).toBe("[PII:email:1] ... [PII:email:1] again")
  })

  it("is fail-safe on non-string/empty input", () => {
    const vault = createVault({ root })
    expect(tokenize("", vault)).toEqual({ text: "", matches: [], tokenized: false })
    expect(tokenize(undefined, vault)).toEqual({ text: undefined, matches: [], tokenized: false })
  })
})

describe("detokenize", () => {
  it("reverses a tokenize() call exactly", () => {
    const vault = createVault({ root })
    const original = "contact alice@example.com for details"
    const { text } = tokenize(original, vault)
    expect(detokenize(text, vault)).toBe(original)
  })

  it("leaves unknown placeholders untouched", () => {
    const vault = createVault({ root })
    expect(detokenize("see [PII:email:1]", vault)).toBe("see [PII:email:1]")
  })

  it("round-trips text with no placeholders unchanged", () => {
    const vault = createVault({ root })
    expect(detokenize("plain text", vault)).toBe("plain text")
  })
})

// Deterministic pseudo-random generator (mulberry32) — avoids adding a
// property-testing dependency to this package while still exercising many
// varied inputs. Seeded for reproducibility.
function mulberry32(seed: number): () => number {
  let a = seed
  return () => {
    a |= 0
    a = (a + 0x6d2b79f5) | 0
    let t = Math.imul(a ^ (a >>> 15), 1 | a)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

const WORD_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

function randomWord(rand: () => number, maxLen: number): string {
  const len = 1 + Math.floor(rand() * maxLen)
  let out = ""
  for (let i = 0; i < len; i++) out += WORD_CHARS[Math.floor(rand() * WORD_CHARS.length)]
  return out
}

function randomEmail(rand: () => number): string {
  return `${randomWord(rand, 10)}@${randomWord(rand, 10)}.com`
}

describe("round-trip property", () => {
  it("tokenize -> detokenize is the identity for arbitrary text sprinkled with emails", () => {
    const rand = mulberry32(42)
    for (let run = 0; run < 50; run++) {
      const partCount = Math.floor(rand() * 8)
      const parts: string[] = []
      for (let i = 0; i < partCount; i++) {
        parts.push(rand() < 0.5 ? randomEmail(rand) : randomWord(rand, 12))
      }
      const original = parts.join(" ")
      const vault = createVault({ root, sessionId: `prop-${run}` })
      const { text } = tokenize(original, vault)
      expect(detokenize(text, vault)).toBe(original)
      vault.teardown()
    }
  })
})
