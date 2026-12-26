// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// The window between the containment check and the open, made deterministic: the open is
// wrapped so a test can change the tree at exactly that moment.
import { chmodSync, mkdirSync, mkdtempSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { afterEach, expect, it, vi } from "vitest"

const hook = vi.hoisted((): { beforeOpen: (() => void) | null } => ({ beforeOpen: null }))

vi.mock("node:fs", async (importOriginal) => {
  const real = await importOriginal<typeof import("node:fs")>()
  return {
    ...real,
    openSync: (...args: Parameters<typeof real.openSync>): number => {
      const run = hook.beforeOpen
      hook.beforeOpen = null
      run?.()
      return real.openSync(...args)
    },
  }
})

import { hardenPaths } from "../remediate/fs-harden.js"

const roots: string[] = []

function tree(): string {
  const dir = mkdtempSync(join(tmpdir(), "nomark-defend-"))
  roots.push(dir)
  mkdirSync(join(dir, "d"))
  writeFileSync(join(dir, "d", "k.key"), "x")
  chmodSync(join(dir, "d", "k.key"), 0o644)
  return dir
}

afterEach(() => {
  hook.beforeOpen = null
  for (const r of roots.splice(0)) rmSync(r, { recursive: true, force: true })
})

it("refuses a target whose parent is swapped for a link after the check, and leaves the outside file alone", () => {
  const estate = tree()
  const outside = tree()
  hook.beforeOpen = (): void => {
    renameSync(join(estate, "d"), join(estate, "d.real"))
    symlinkSync(join(outside, "d"), join(estate, "d"))
  }
  const res = hardenPaths(estate, [{ path: "d/k.key", kind: "file" }], "linux")
  expect(res).toEqual({ ok: false, changed: 0, detail: "0 of 1 paths tightened; 1 refused (moved during check)" })
  expect(statSync(join(outside, "d", "k.key")).mode & 0o7777).toBe(0o644)
})

it("the wrapped open changes nothing when the tree holds still", () => {
  const estate = tree()
  const res = hardenPaths(estate, [{ path: "d/k.key", kind: "file" }], "linux")
  expect(res).toEqual({ ok: true, changed: 1, detail: "1 of 1 paths tightened" })
  expect(statSync(join(estate, "d", "k.key")).mode & 0o7777).toBe(0o600)
})
