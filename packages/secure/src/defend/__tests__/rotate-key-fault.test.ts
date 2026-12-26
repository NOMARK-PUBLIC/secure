// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// A write that fails while the rotation is being staged, made deterministic: fsync is wrapped
// so a test can fail the Nth one, as a full disk would. open and rename are wrapped too, so a
// test can act as another writer at a chosen step and crash right after the key rename.
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { afterEach, expect, it, vi } from "vitest"

const fault = vi.hoisted(
  (): { failAt: number; seen: number; onRetiredKeyOpen: (() => void) | null; crashAfterKeyRename: boolean } => ({
    failAt: 0,
    seen: 0,
    onRetiredKeyOpen: null,
    crashAfterKeyRename: false,
  })
)

vi.mock("node:fs", async (importOriginal) => {
  const real = await importOriginal<typeof import("node:fs")>()
  return {
    ...real,
    fsyncSync: (fd: number): void => {
      if (fault.failAt > 0 && ++fault.seen === fault.failAt) {
        throw Object.assign(new Error("ENOSPC: no space left on device, fsync"), { code: "ENOSPC" })
      }
      real.fsyncSync(fd)
    },
    openSync: (...args: Parameters<typeof real.openSync>): number => {
      const hook = fault.onRetiredKeyOpen
      if (hook !== null && /retired\/\d{8}T\d{6}Z\/memory-integrity\.key$/.test(String(args[0]))) {
        fault.onRetiredKeyOpen = null
        hook()
      }
      return real.openSync(...args)
    },
    renameSync: (src: Parameters<typeof real.renameSync>[0], dest: Parameters<typeof real.renameSync>[1]): void => {
      real.renameSync(src, dest)
      if (fault.crashAfterKeyRename && String(src).endsWith(".rotation-new.key")) {
        fault.crashAfterKeyRename = false
        throw new Error("simulated crash after the key rename")
      }
    },
  }
})

import { attestMemory } from "../../memory/attest.js"
import { memoryKeyPath, PRIVATE_DIR, readMemoryKey } from "../../memory/key.js"
import { memoryLedgerPath, recordMemoryWrite } from "../../memory/ledger.js"
import { verifySurfaces } from "../../verify/verify.js"
import { rotateMemoryKey, rotationJournalPath } from "../remediate/rotate-key.js"

const NOW = new Date("2026-12-02T10:15:00.000Z")
const roots: string[] = []

function seed(): string {
  const root = mkdtempSync(join(tmpdir(), "nomark-defend-"))
  roots.push(root)
  const lessons = join(root, "tasks/lessons.md")
  mkdirSync(dirname(lessons), { recursive: true })
  writeFileSync(lessons, "# lessons\n")
  attestMemory(root, { announce: () => undefined })
  return root
}

afterEach(() => {
  fault.failAt = 0
  fault.seen = 0
  fault.onRetiredKeyOpen = null
  fault.crashAfterKeyRename = false
  for (const r of roots.splice(0)) rmSync(r, { recursive: true, force: true })
})

// fsync 1 is the journal, 2 the staged key, 3 the staged ledger.
it.each([1, 2, 3])("a failed write at staging step %i leaves nothing behind, and the next rotation works", (step) => {
  const root = seed()
  const key = readFileSync(memoryKeyPath(root), "utf8")
  const ledger = readFileSync(memoryLedgerPath(root), "utf8")
  fault.failAt = step
  const res = rotateMemoryKey(root, { mode: "scheduled", now: NOW, env: {} })
  fault.failAt = 0
  expect(res.ok).toBe(false)
  expect(res.detail).toBe("refused: the rotation could not be staged; nothing was changed")
  expect(readFileSync(memoryKeyPath(root), "utf8")).toBe(key)
  expect(readFileSync(memoryLedgerPath(root), "utf8")).toBe(ledger)
  for (const name of ["rotation.json", ".rotation-new.key", ".rotation-new.jsonl", "retired"]) {
    expect([name, existsSync(join(root, PRIVATE_DIR, name))]).toEqual([name, false])
  }
  expect(existsSync(rotationJournalPath(root))).toBe(false)
  expect(rotateMemoryKey(root, { mode: "scheduled", now: NOW, env: {} }).ok).toBe(true)
})

it("a ledger another writer creates while the retired key copy is written never sits beside the new key, even through a crash", () => {
  const root = seed()
  const mee = ".nomark/metrics/trust/ledger.jsonl"
  mkdirSync(dirname(join(root, mee)), { recursive: true })
  writeFileSync(join(root, mee), "{\"e\":1}\n")
  const oldKey = readMemoryKey(root) ?? ""
  fault.onRetiredKeyOpen = (): void => {
    recordMemoryWrite(root, { surface: "mee-ledger", path: mee, content: readFileSync(join(root, mee), "utf8"), ts: NOW.toISOString() }, oldKey)
  }
  fault.crashAfterKeyRename = true
  expect(() => rotateMemoryKey(root, { mode: "scheduled", now: NOW, env: {} })).toThrow("simulated crash after the key rename")
  expect(fault.onRetiredKeyOpen).toBeNull()
  expect(verifySurfaces({ repoRoot: root, ledgerPath: memoryLedgerPath(root), keyPath: memoryKeyPath(root) }).quarantine).toEqual([])
  const res = rotateMemoryKey(root, { mode: "scheduled", now: NOW, env: {}, resume: true })
  expect(res.ok).toBe(true)
  expect(existsSync(join(root, res.retired_dir ?? "", "interloper-1.jsonl"))).toBe(true)
  expect(verifySurfaces({ repoRoot: root, ledgerPath: memoryLedgerPath(root), keyPath: memoryKeyPath(root) }).quarantine).toEqual([])
})
