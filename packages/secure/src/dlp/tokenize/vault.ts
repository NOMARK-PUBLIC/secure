// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// F-074 SEC-US-010 — session-scoped tokenization vault.
//
// Holds the placeholder <-> plaintext mapping produced by tokenize() so that
// detokenize() can reverse it later in the same session. Persisted under
// .nomark/private/dlp-tokenize/<sessionId>.json — a directory .gitignore
// already excludes wholesale (see repo .gitignore: ".nomark/private/") — and
// deleted on teardown() so plaintext never survives session end (PRD FR — no
// plaintext beyond session teardown).

import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs"
import { randomUUID } from "node:crypto"
import { join } from "node:path"

export type VaultOptions = {
  root?: string
  sessionId?: string
}

export type SessionVault = {
  readonly sessionId: string
  readonly path: string
  /** returns the placeholder for `value` under `category`, reusing an existing one if seen before */
  add(category: string, value: string): string
  /** resolves a `[PII:<category>:<n>]` placeholder back to its plaintext value, or undefined if unknown */
  resolve(placeholder: string): string | undefined
  /** deletes the on-disk vault file — plaintext no longer recoverable after this call */
  teardown(): void
}

function vaultDir(root?: string): string {
  const resolved = root ?? process.env.NOMARK_VAULT_ROOT ?? process.cwd()
  return join(resolved, ".nomark", "private", "dlp-tokenize")
}

export function createVault(opts?: VaultOptions): SessionVault {
  const sessionId = opts?.sessionId ?? randomUUID()
  const dir = vaultDir(opts?.root)
  const path = join(dir, `${sessionId}.json`)

  const valueToPlaceholder = new Map<string, string>()
  const placeholderToValue = new Map<string, string>()
  const counters = new Map<string, number>()
  let torn = false

  function persist(): void {
    mkdirSync(dir, { recursive: true })
    const record = Object.fromEntries(placeholderToValue)
    writeFileSync(path, `${JSON.stringify(record, null, 2)}\n`, { encoding: "utf8", mode: 0o600 })
  }

  return {
    sessionId,
    path,
    add(category: string, value: string): string {
      if (torn) throw new Error("cannot add to a torn-down vault")
      const key = `${category} ${value}`
      const existing = valueToPlaceholder.get(key)
      if (existing) return existing

      const n = (counters.get(category) ?? 0) + 1
      counters.set(category, n)
      const placeholder = `[PII:${category}:${n}]`
      valueToPlaceholder.set(key, placeholder)
      placeholderToValue.set(placeholder, value)
      persist()
      return placeholder
    },
    resolve(placeholder: string): string | undefined {
      return placeholderToValue.get(placeholder)
    },
    teardown(): void {
      torn = true
      valueToPlaceholder.clear()
      placeholderToValue.clear()
      counters.clear()
      if (existsSync(path)) rmSync(path, { force: true })
    },
  }
}
