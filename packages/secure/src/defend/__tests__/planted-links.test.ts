// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// A repository can commit a symbolic link at any path. These tests plant one at each file the
// defender owns and assert that nothing outside the estate is read as state or written to.
import { execFileSync } from "node:child_process"
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, rmSync, symlinkSync, utimesSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { afterEach, describe, expect, it } from "vitest"
import { attestMemory } from "../../memory/attest.js"
import { memoryKeyPath } from "../../memory/key.js"
import { runDefendCommand } from "../command.js"
import { runDefender } from "../engine.js"
import type { DefenderOptions } from "../engine.js"
import { DefendFileError } from "../files.js"
import { DefendLockError, emptyState } from "../graph.js"
import { DefendLedgerError } from "../ledger.js"
import { DEFEND_DIR, LEDGER_FILENAME, LOCK_FILENAME, STATE_FILENAME } from "../types.js"
import type { DefendState, RunReport } from "../types.js"

const KEY = ".nomark/private/memory-integrity.key"
const roots: string[] = []

afterEach(() => {
  for (const r of roots.splice(0)) rmSync(r, { recursive: true, force: true })
})

function tmp(): string {
  const dir = mkdtempSync(join(tmpdir(), "nomark-defend-"))
  roots.push(dir)
  return dir
}

function put(root: string, rel: string, body = "x", mode?: number): string {
  const p = join(root, rel)
  mkdirSync(dirname(p), { recursive: true })
  writeFileSync(p, body)
  if (mode !== undefined) chmodSync(p, mode)
  return p
}

function estate(): string {
  const root = tmp()
  const git = (...args: string[]): void => {
    execFileSync("git", ["-c", "commit.gpgsign=false", ...args], { cwd: root, stdio: "ignore" })
  }
  git("init", "-q")
  git("config", "user.email", "defend@test.invalid")
  git("config", "user.name", "defend test")
  put(root, ".gitignore", ".nomark/private/\n")
  git("add", "--", ".gitignore")
  git("commit", "-q", "-m", "t")
  mkdirSync(join(root, DEFEND_DIR), { recursive: true, mode: 0o700 })
  chmodSync(join(root, ".nomark/private"), 0o700)
  return root
}

function defend(root: string, over: Partial<DefenderOptions> = {}): RunReport {
  return runDefender({ root, apply: false, platform: "linux", env: {}, ...over })
}

function command(root: string, args: readonly string[]): { readonly code: number; readonly out: string; readonly err: string } {
  const out: string[] = []
  const err: string[] = []
  const code = runDefendCommand(
    args,
    { stdout: (l) => out.push(l), stderr: (l) => err.push(l) },
    { root, env: {}, isTTY: true, now: () => new Date(), platform: "linux" },
  )
  return { code, out: out.join("\n"), err: err.join("\n") }
}

describe("links planted at the defender's own paths", () => {
  it("state.json linked to a file outside the estate is refused, not loaded as state", () => {
    const root = estate()
    const planted: DefendState = { ...emptyState(), inventory_ts: "2026-12-01T00:00:00.000Z" }
    const outside = put(tmp(), "state.json", JSON.stringify(planted))
    symlinkSync(outside, join(root, DEFEND_DIR, STATE_FILENAME))
    expect(() => defend(root)).toThrow(DefendFileError)
    expect(lstatSync(join(root, DEFEND_DIR, STATE_FILENAME)).isSymbolicLink()).toBe(true)
  })

  it("state.lock linked to a file outside the estate is held, not stolen", () => {
    const root = estate()
    const outside = put(tmp(), "lock", "999999999")
    symlinkSync(outside, join(root, DEFEND_DIR, LOCK_FILENAME))
    expect(() => defend(root)).toThrow(DefendLockError)
    expect(lstatSync(join(root, DEFEND_DIR, LOCK_FILENAME)).isSymbolicLink()).toBe(true)
  })

  it("ledger.jsonl as a dangling link: a plan-only run creates nothing outside the estate", () => {
    const root = estate()
    put(root, "tasks/lessons.md", "lesson\n")
    attestMemory(root, { announce: () => undefined })
    const old = new Date(Date.now() - 200 * 86_400_000)
    utimesSync(memoryKeyPath(root), old, old)
    const outside = tmp()
    symlinkSync(join(outside, "planted.txt"), join(root, DEFEND_DIR, LEDGER_FILENAME))
    expect(() => defend(root)).toThrow(DefendLedgerError)
    expect(readdirSync(outside)).toEqual([])
  })

  it(".nomark linked to a directory outside the estate: a plan-only run writes nothing there", () => {
    const root = tmp()
    const outside = tmp()
    put(outside, "private/memory-integrity.key", "k", 0o644)
    symlinkSync(outside, join(root, ".nomark"))
    expect(() => defend(root)).toThrow(DefendFileError)
    expect(existsSync(join(outside, "private/defend"))).toBe(false)
  })

  it.each([".nomark", ".nomark/private", DEFEND_DIR])(
    "%s linked to a defended estate elsewhere: status and verify refuse it as run does, and report nothing as clean",
    (rel) => {
      const elsewhere = estate()
      put(elsewhere, KEY, "k", 0o644)
      expect(command(elsewhere, ["run", "--apply"]).code).toBe(0)
      expect(command(elsewhere, ["status"]).code).toBe(0)
      const root = estate()
      rmSync(join(root, ".nomark"), { recursive: true, force: true })
      mkdirSync(join(root, rel, ".."), { recursive: true })
      symlinkSync(join(elsewhere, rel), join(root, rel))
      for (const args of [["run"], ["status"], ["status", "--json"], ["verify"]]) {
        const out = command(root, args)
        expect([args, out.code]).toEqual([args, 1])
        expect(out.err).toContain(`${rel} is a symbolic link or not a directory`)
        expect(out.out).toBe("")
      }
    },
  )

  it("the key file check still runs for an ordinary estate", () => {
    const root = estate()
    put(root, KEY, "k", 0o644)
    expect(defend(root).weaknesses.map((w) => w.rule)).toEqual(["key-file-mode"])
  })
})
