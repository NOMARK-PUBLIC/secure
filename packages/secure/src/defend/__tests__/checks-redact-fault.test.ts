// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// The secrets detector fails open by design: on an internal fault it returns no matches and an
// error. The check must not count such a file as scanned clean.
import { execFileSync } from "node:child_process"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { afterEach, expect, it, vi } from "vitest"

vi.mock("../../redact/index.js", () => ({
  redact: (text: string): { text: string; matches: readonly never[]; redacted: boolean; error: string } => ({
    text,
    matches: [],
    redacted: false,
    error: "detector fault",
  }),
}))

import { checkSecretExposure } from "../checks/secret-exposure.js"

const roots: string[] = []

afterEach(() => {
  for (const r of roots.splice(0)) rmSync(r, { recursive: true, force: true })
})

it("names a file the detector faulted on as not scanned, never as clean", () => {
  const r = mkdtempSync(join(tmpdir(), "nomark-defend-"))
  roots.push(r)
  const git = (...args: string[]): void => {
    execFileSync("git", ["-c", "commit.gpgsign=false", ...args], { cwd: r, stdio: "ignore" })
  }
  git("init", "-q")
  git("config", "user.email", "defend@test.invalid")
  git("config", "user.name", "defend test")
  writeFileSync(join(r, "a.txt"), "plain text")
  git("add", "--", "a.txt")
  git("commit", "-q", "-m", "t")
  const o = checkSecretExposure({
    root: r,
    now: new Date("2026-12-01T00:00:00.000Z"),
    maxKeyAgeDays: 90,
    advisoriesPath: null,
    state: { version: 1, assets: [], weaknesses: [], intents: [], inventory_ts: null, memory_ledger_anchor: null, not_assessed: [] },
  })
  expect(o.ran).toBe(true)
  expect(o.findings).toEqual([])
  expect(o.skipped).toBe("partial: the detector faulted on 1 file(s): a.txt")
})
