// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// AC2: `.nomark/private/` must never be staged — the HMAC key + integrity
// ledger live there and are gitignored. This asserts against the REAL repo's
// git ignore rules (not a fixture) via `git check-ignore`.

import { execFileSync } from "node:child_process"
import { join } from "node:path"

import { describe, expect, it } from "vitest"

function repoRoot(): string {
  return execFileSync("git", ["rev-parse", "--show-toplevel"], {
    cwd: __dirname,
    encoding: "utf8",
  }).trim()
}

function isIgnored(repoRelPath: string): boolean {
  const root = repoRoot()
  try {
    // exit 0 => path is ignored; exit 1 => not ignored.
    execFileSync("git", ["check-ignore", "-q", "--", join(root, repoRelPath)], { cwd: root })
    return true
  } catch {
    return false
  }
}

describe("gitignore covers memory-integrity private state", () => {
  it("ignores the HMAC key path", () => {
    expect(isIgnored(".nomark/private/memory-integrity.key")).toBe(true)
  })

  it("ignores the memory-integrity ledger path", () => {
    expect(isIgnored(".nomark/private/memory-integrity.jsonl")).toBe(true)
  })

  it("ignores the whole .nomark/private/ directory", () => {
    expect(isIgnored(".nomark/private/anything-at-all")).toBe(true)
  })
})
