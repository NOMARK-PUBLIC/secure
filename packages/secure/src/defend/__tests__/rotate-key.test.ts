// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { execFileSync, spawn } from "node:child_process"
import { appendFileSync, existsSync, linkSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { afterEach, describe, expect, it } from "vitest"
import { attestMemory, verifyMemory } from "../../memory/attest.js"
import { memoryKeyPath, PRIVATE_DIR, readMemoryKey } from "../../memory/key.js"
import { memoryLedgerPath, readMemoryLedger, recordMemoryWrite, verifyMemoryChain } from "../../memory/ledger.js"
import { verifySurfaces } from "../../verify/verify.js"
import type { VerifyReport } from "../../verify/types.js"
import { rotateMemoryKey, rotationJournalPath } from "../remediate/rotate-key.js"
import type { RotationMode, RotationResult, RotationStage } from "../remediate/rotate-key.js"

const NOW = new Date("2026-12-02T10:15:00.000Z")
const MEE = ".nomark/metrics/trust/ledger.jsonl"
const CANNOT_RESUME = "cannot resume; restore from the retired copy by hand, then delete .nomark/private/rotation.json; the next rotation removes the staged files"
const roots: string[] = []

function put(root: string, rel: string, content: string): void {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), content)
}

function seed(): string {
  const root = mkdtempSync(join(tmpdir(), "nomark-defend-"))
  roots.push(root)
  put(root, "tasks/lessons.md", "# lessons\n")
  put(root, ".nomark/memory/a.md", "memory a\n")
  put(root, "tasks/instincts/i1.md", "instinct one\n")
  put(root, ".nomark/metrics/trust/ledger.jsonl", "{\"e\":1}\n")
  attestMemory(root, { announce: () => undefined })
  return root
}

function rotate(root: string, mode: RotationMode, extra: { readonly resume?: boolean; readonly onStage?: (s: RotationStage) => void; readonly env?: Record<string, string> } = {}): RotationResult {
  return rotateMemoryKey(root, { mode, now: NOW, env: {}, ...extra })
}

function surfaces(root: string): VerifyReport {
  return verifySurfaces({ repoRoot: root, ledgerPath: memoryLedgerPath(root), keyPath: memoryKeyPath(root) })
}

function bytes(path: string): string | null {
  return existsSync(path) ? readFileSync(path).toString("hex") : null
}

function priv(root: string, name: string): string {
  return join(root, PRIVATE_DIR, name)
}

function retired(root: string, res: RotationResult): string {
  if (res.retired_dir === null) throw new Error("no retired dir")
  return join(root, res.retired_dir)
}

function mode(path: string): number {
  return statSync(path).mode & 0o777
}

function expectUntouched(root: string, key: string | null, ledger: string | null): void {
  expect(bytes(memoryKeyPath(root))).toBe(key)
  expect(bytes(memoryLedgerPath(root))).toBe(ledger)
  expect(existsSync(rotationJournalPath(root))).toBe(false)
  expect(existsSync(priv(root, ".rotation-new.key"))).toBe(false)
  expect(existsSync(priv(root, ".rotation-new.jsonl"))).toBe(false)
  expect(existsSync(priv(root, "retired"))).toBe(false)
}

function crashAt(stage: RotationStage): (s: RotationStage) => void {
  return (s: RotationStage): void => {
    if (s === stage) throw new Error(`crash at ${s}`)
  }
}

afterEach(() => {
  for (const r of roots.splice(0)) rmSync(r, { recursive: true, force: true })
})

describe("rotateMemoryKey scheduled", () => {
  it("re-signs verified content under a new key and retires the old ledger and key", () => {
    const root = seed()
    const oldKey = readFileSync(memoryKeyPath(root))
    const oldLedger = readFileSync(memoryLedgerPath(root))
    const res = rotate(root, "scheduled")
    expect(res.ok).toBe(true)
    expect(readFileSync(memoryKeyPath(root)).equals(oldKey)).toBe(false)
    expect(verifyMemory(root).ok).toBe(true)
    const report = surfaces(root)
    expect(report.quarantine).toEqual([])
    expect(report.chainOk).toBe(true)
    const dir = retired(root, res)
    expect(res.retired_dir).toBe(".nomark/private/retired/20261202T101500Z")
    expect(readFileSync(join(dir, "memory-integrity.jsonl")).equals(oldLedger)).toBe(true)
    expect(readFileSync(join(dir, "memory-integrity.key")).equals(oldKey)).toBe(true)
    expect(mode(join(dir, "memory-integrity.jsonl"))).toBe(0o600)
    expect(mode(join(dir, "memory-integrity.key"))).toBe(0o600)
    expect(existsSync(rotationJournalPath(root))).toBe(false)
    expect(existsSync(priv(root, ".rotation-new.key"))).toBe(false)
    expect(existsSync(priv(root, ".rotation-new.jsonl"))).toBe(false)
    expect(res.carried).toBe(3 + 1)
    expect(res.old_count).toBe(4)
    expect(res.old_key_retained).toBe(true)
    expect(res.interlopers).toBe(0)
  })

  it("does not vouch for a surface file that had no record", () => {
    const root = seed()
    put(root, ".nomark/memory/unrecorded.md", "never attested\n")
    const res = rotate(root, "scheduled")
    expect(res.ok).toBe(true)
    const paths = readMemoryLedger(memoryLedgerPath(root)).map((r) => r.path)
    expect(paths).not.toContain(".nomark/memory/unrecorded.md")
    expect(res.carried).toBe(4)
  })

  it("does not sign trust-ledger content that changed during the rotation; the verifier still flags it", () => {
    const root = seed()
    const res = rotate(root, "scheduled", {
      onStage: (s) => {
        if (s === "key-installed") put(root, MEE, "{\"e\":\"forged\"}\n")
      },
    })
    expect(res.ok).toBe(true)
    expect(res.drifted).toBe(1)
    expect(surfaces(root).quarantine.map((q) => q.path)).toEqual([MEE])
    expect(existsSync(rotationJournalPath(root))).toBe(false)
  })

  it("a surface edited during the rotation does not fail a sound swap: the journal goes and the drift is reported", () => {
    const root = seed()
    const res = rotate(root, "scheduled", {
      onStage: (s) => {
        if (s === "key-installed") put(root, "tasks/lessons.md", "# edited\n")
      },
    })
    expect(res.ok).toBe(true)
    expect(res.drifted).toBe(1)
    expect(res.detail).toContain("1 recorded file(s) changed during the rotation")
    expect(existsSync(rotationJournalPath(root))).toBe(false)
    const report = surfaces(root)
    expect(report.chainOk).toBe(true)
    expect(report.quarantine.map((q) => q.path)).toEqual(["tasks/lessons.md"])
  })
})

describe("the trust ledger is signed only when it verifies under the old key", () => {
  it("refuses a trust ledger that changed since its record, and changes nothing", () => {
    const root = seed()
    const key = bytes(memoryKeyPath(root))
    const ledger = bytes(memoryLedgerPath(root))
    put(root, MEE, "{\"e\":\"forged\"}\n")
    expect(surfaces(root).quarantine.map((q) => q.path)).toEqual([MEE])
    const res = rotate(root, "scheduled")
    expect(res.ok).toBe(false)
    expect(res.detail).toBe(`refused: 1 recorded surface file(s) missing or changed since their record, first ${MEE}`)
    expectUntouched(root, key, ledger)
  })

  it("gives no record to a trust ledger that never had one", () => {
    const root = mkdtempSync(join(tmpdir(), "nomark-defend-"))
    roots.push(root)
    put(root, "tasks/lessons.md", "# lessons\n")
    attestMemory(root, { announce: () => undefined })
    put(root, MEE, "{\"e\":1}\n")
    const res = rotate(root, "scheduled")
    expect(res.ok).toBe(true)
    expect(readMemoryLedger(memoryLedgerPath(root)).map((r) => r.path)).toEqual(["tasks/lessons.md"])
  })
})

describe("exposure: a ledger that appears after the key was installed", () => {
  it("written under the old key is set aside, so no ledger is active", () => {
    const root = seed()
    const oldKey = readMemoryKey(root) ?? ""
    const res = rotate(root, "exposure", {
      onStage: (s) => {
        if (s === "key-installed") recordMemoryWrite(root, { surface: "mee-ledger", path: MEE, content: "x", ts: NOW.toISOString() }, oldKey)
      },
    })
    expect(res.ok).toBe(true)
    expect(res.interlopers).toBe(1)
    expect(existsSync(memoryLedgerPath(root))).toBe(false)
    expect(existsSync(join(retired(root, res), "interloper-1.jsonl"))).toBe(true)
    expect(surfaces(root).quarantine).toEqual([])
  })

  it("written under the new key is kept, and the result does not say no ledger is active", () => {
    const root = seed()
    const res = rotate(root, "exposure", {
      onStage: (s) => {
        if (s === "key-installed") {
          recordMemoryWrite(root, { surface: "mee-ledger", path: MEE, content: readFileSync(join(root, MEE), "utf8"), ts: NOW.toISOString() }, readMemoryKey(root) ?? "")
        }
      },
    })
    expect(res.ok).toBe(true)
    expect(res.interlopers).toBe(0)
    expect(verifyMemoryChain(readMemoryLedger(memoryLedgerPath(root)), readMemoryKey(root) ?? "")).toBe(1)
    expect(res.detail).not.toContain("no ledger is active")
  })
})

describe("resume from the remaining crash windows", () => {
  it("a crash before the retired directory exists resumes to a clean refusal, and a fresh rotation then works", () => {
    const root = seed()
    const key = bytes(memoryKeyPath(root))
    const ledger = bytes(memoryLedgerPath(root))
    expect(() => rotate(root, "scheduled", { onStage: crashAt("staged") })).toThrow("crash at staged")
    rmSync(priv(root, "retired"), { recursive: true })
    const res = rotate(root, "scheduled", { resume: true })
    expect(res.ok).toBe(false)
    expect(res.detail).toBe("interrupted before any change; staged files removed; run the rotation again")
    expectUntouched(root, key, ledger)
    expect(rotate(root, "scheduled").ok).toBe(true)
  })

  it("a crash after the ledger was linked but before the staged copy was removed does not call its own ledger an interloper", () => {
    const root = seed()
    expect(() => rotate(root, "scheduled", { onStage: crashAt("key-installed") })).toThrow("crash at key-installed")
    linkSync(priv(root, ".rotation-new.jsonl"), memoryLedgerPath(root))
    const res = rotate(root, "scheduled", { resume: true })
    expect(res.ok).toBe(true)
    expect(res.interlopers).toBe(0)
    expect(statSync(memoryLedgerPath(root)).nlink).toBe(1)
    expect(readdirSync(retired(root, res)).filter((n) => n.startsWith("interloper"))).toEqual([])
    expect(surfaces(root).quarantine).toEqual([])
  })
})

describe("no-quarantine-window invariant: the verifier never sees a ledger and key that disagree", () => {
  for (const m of ["scheduled", "exposure"] as const) {
    it(`${m}: verifySurfaces quarantines nothing at every stage`, () => {
      const root = seed()
      const seen: RotationStage[] = []
      const res = rotate(root, m, {
        onStage: (s) => {
          seen.push(s)
          expect(surfaces(root).quarantine).toEqual([])
        },
      })
      expect(res.ok).toBe(true)
      expect(seen).toEqual(["staged", "ledger-retired", "key-installed"])
      expect(surfaces(root).quarantine).toEqual([])
    })
  }
})

describe("preconditions refuse and change nothing", () => {
  it("refuses a drifted surface file", () => {
    const root = seed()
    put(root, "tasks/lessons.md", "# lessons, edited\n")
    const key = bytes(memoryKeyPath(root))
    const ledger = bytes(memoryLedgerPath(root))
    const res = rotate(root, "scheduled")
    expect(res.ok).toBe(false)
    expectUntouched(root, key, ledger)
  })

  it("refuses a missing surface file", () => {
    const root = seed()
    rmSync(join(root, "tasks/instincts/i1.md"))
    const key = bytes(memoryKeyPath(root))
    const ledger = bytes(memoryLedgerPath(root))
    expect(rotate(root, "scheduled").ok).toBe(false)
    expectUntouched(root, key, ledger)
  })

  it("refuses a ledger with a flipped record", () => {
    const root = seed()
    const lp = memoryLedgerPath(root)
    writeFileSync(lp, readFileSync(lp, "utf8").replace('"ts":"2', '"ts":"3'))
    const key = bytes(memoryKeyPath(root))
    const ledger = bytes(lp)
    expect(rotate(root, "scheduled").ok).toBe(false)
    expectUntouched(root, key, ledger)
  })

  it("refuses when an environment override is set", () => {
    const root = seed()
    const key = bytes(memoryKeyPath(root))
    const ledger = bytes(memoryLedgerPath(root))
    expect(rotate(root, "scheduled", { env: { NOMARK_MEMORY_KEY: "/elsewhere/key" } }).ok).toBe(false)
    expect(rotate(root, "exposure", { env: { NOMARK_MEMORY_LEDGER: "/elsewhere/ledger" } }).ok).toBe(false)
    expectUntouched(root, key, ledger)
  })

  it("refuses a symlinked key", () => {
    const root = seed()
    const kp = memoryKeyPath(root)
    const real = join(root, "real.key")
    writeFileSync(real, readFileSync(kp))
    rmSync(kp)
    symlinkSync(real, kp)
    const key = bytes(kp)
    const ledger = bytes(memoryLedgerPath(root))
    const res = rotate(root, "exposure")
    expect(res.ok).toBe(false)
    expectUntouched(root, key, ledger)
    expect(bytes(real)).toBe(key)
  })

  it("refuses a symlinked ancestor of the private directory", () => {
    const root = seed()
    const outside = mkdtempSync(join(tmpdir(), "nomark-defend-"))
    roots.push(outside)
    renameSync(join(root, ".nomark"), join(outside, ".nomark"))
    symlinkSync(join(outside, ".nomark"), join(root, ".nomark"))
    const key = bytes(memoryKeyPath(root))
    const ledger = bytes(memoryLedgerPath(root))
    expect(key).not.toBeNull()
    for (const m of ["scheduled", "exposure"] as const) {
      const res = rotate(root, m)
      expect(res.ok).toBe(false)
      expect(res.detail).toContain("symbolic link")
      expectUntouched(root, key, ledger)
      expect(rotate(root, m, { resume: true }).ok).toBe(false)
    }
  })

  it("refuses when there is no key", () => {
    const root = mkdtempSync(join(tmpdir(), "nomark-defend-"))
    roots.push(root)
    expect(rotate(root, "scheduled").ok).toBe(false)
    expect(existsSync(join(root, PRIVATE_DIR))).toBe(false)
  })

  it("refuses when a journal exists and resume was not asked for", () => {
    const root = seed()
    writeFileSync(rotationJournalPath(root), "{}\n")
    const key = bytes(memoryKeyPath(root))
    const ledger = bytes(memoryLedgerPath(root))
    const res = rotate(root, "scheduled")
    expect(res.ok).toBe(false)
    expect(res.detail).toContain("resuming is an owner action")
    expect(readFileSync(rotationJournalPath(root), "utf8")).toBe("{}\n")
    expect(bytes(memoryKeyPath(root))).toBe(key)
    expect(bytes(memoryLedgerPath(root))).toBe(ledger)
    expect(existsSync(priv(root, "retired"))).toBe(false)
  })
})

describe("rotateMemoryKey exposure", () => {
  it("installs a new key, retires the ledger, and keeps no copy of the old key", () => {
    const root = seed()
    const oldKey = readFileSync(memoryKeyPath(root))
    const oldLedger = readFileSync(memoryLedgerPath(root))
    const res = rotate(root, "exposure")
    expect(res.ok).toBe(true)
    expect(res.carried).toBe(0)
    expect(res.old_key_retained).toBe(false)
    expect(res.detail).toContain("nomark-secure memory attest")
    expect(readFileSync(memoryKeyPath(root)).equals(oldKey)).toBe(false)
    expect(existsSync(memoryLedgerPath(root))).toBe(false)
    const dir = retired(root, res)
    expect(readFileSync(join(dir, "memory-integrity.jsonl")).equals(oldLedger)).toBe(true)
    expect(existsSync(join(dir, "memory-integrity.key"))).toBe(false)
    const report = surfaces(root)
    expect(report.ledgerPresent).toBe(false)
    expect(report.quarantine).toEqual([])
    attestMemory(root, { announce: () => undefined })
    expect(verifyMemory(root).ok).toBe(true)
  })
})

describe("crash and resume", () => {
  it("resumes after a crash at ledger-retired", () => {
    const root = seed()
    const oldKey = bytes(memoryKeyPath(root))
    expect(() => rotate(root, "scheduled", { onStage: crashAt("ledger-retired") })).toThrow("crash at ledger-retired")
    expect(existsSync(rotationJournalPath(root))).toBe(true)
    expect(existsSync(memoryLedgerPath(root))).toBe(false)
    expect(bytes(memoryKeyPath(root))).toBe(oldKey)
    const res = rotate(root, "scheduled", { resume: true })
    expect(res.ok).toBe(true)
    expect(verifyMemory(root).ok).toBe(true)
    expect(bytes(memoryKeyPath(root))).not.toBe(oldKey)
    expect(existsSync(rotationJournalPath(root))).toBe(false)
  })

  it("resumes after a crash at key-installed", () => {
    const root = seed()
    expect(() => rotate(root, "scheduled", { onStage: crashAt("key-installed") })).toThrow("crash at key-installed")
    expect(existsSync(rotationJournalPath(root))).toBe(true)
    const res = rotate(root, "scheduled", { resume: true })
    expect(res.ok).toBe(true)
    expect(verifyMemory(root).ok).toBe(true)
    expect(surfaces(root).quarantine).toEqual([])
    expect(existsSync(rotationJournalPath(root))).toBe(false)
  })

  it("a crash at staged resumes to a clean refusal with nothing changed", () => {
    const root = seed()
    const key = bytes(memoryKeyPath(root))
    const ledger = bytes(memoryLedgerPath(root))
    expect(() => rotate(root, "scheduled", { onStage: crashAt("staged") })).toThrow("crash at staged")
    const res = rotate(root, "scheduled", { resume: true })
    expect(res.ok).toBe(false)
    expect(res.detail).toBe("interrupted before any change; staged files removed; run the rotation again")
    expectUntouched(root, key, ledger)
  })

  it("refuses to resume from a tampered staged ledger and never reinstalls the old key", () => {
    const root = seed()
    const oldKey = bytes(memoryKeyPath(root))
    expect(() => rotate(root, "scheduled", { onStage: crashAt("key-installed") })).toThrow()
    const staged = priv(root, ".rotation-new.jsonl")
    writeFileSync(staged, readFileSync(staged, "utf8").replace("2026-12-02", "2026-12-03"))
    const before = bytes(memoryKeyPath(root))
    expect(before).not.toBe(oldKey)
    const res = rotate(root, "scheduled", { resume: true })
    expect(res.ok).toBe(false)
    expect(res.detail).toBe(CANNOT_RESUME)
    expect(existsSync(rotationJournalPath(root))).toBe(true)
    expect(bytes(memoryKeyPath(root))).toBe(before)
  })

  it("has nothing to resume without a journal", () => {
    const root = seed()
    const res = rotate(root, "scheduled", { resume: true })
    expect(res.ok).toBe(false)
    expect(res.detail).toContain("nothing to resume")
  })
})

describe("concurrent writer", () => {
  it("moves a ledger created during the swap aside as an interloper", () => {
    const root = seed()
    const res = rotate(root, "scheduled", {
      onStage: (s) => {
        if (s === "key-installed") writeFileSync(memoryLedgerPath(root), "{\"from\":\"another writer\"}\n")
      },
    })
    expect(res.ok).toBe(true)
    expect(res.interlopers).toBe(1)
    const dir = retired(root, res)
    expect(readdirSync(dir)).toContain("interloper-1.jsonl")
    expect(readFileSync(join(dir, "interloper-1.jsonl"), "utf8")).toContain("another writer")
    expect(verifyMemory(root).ok).toBe(true)
  })
})

describe("content-free result", () => {
  for (const m of ["scheduled", "exposure"] as const) {
    it(`${m}: the result holds neither the old nor the new key`, () => {
      const root = seed()
      const oldKey = readFileSync(memoryKeyPath(root), "utf8").trim()
      const res = rotate(root, m)
      const newKey = readFileSync(memoryKeyPath(root), "utf8").trim()
      expect(res.ok).toBe(true)
      const text = JSON.stringify(res)
      expect(text).not.toContain(oldKey)
      expect(text).not.toContain(newKey)
    })
  }
})

describe("resume when the journal is one step behind the disk", () => {
  function journalStage(root: string, stage: RotationStage): void {
    const path = rotationJournalPath(root)
    const journal = JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>
    writeFileSync(path, `${JSON.stringify({ ...journal, stage })}\n`)
  }

  it("a crash after the key was installed but before the journal said so resumes, and the retired key is still the old one", () => {
    const root = seed()
    const oldKey = bytes(memoryKeyPath(root))
    expect(() => rotate(root, "scheduled", { onStage: crashAt("key-installed") })).toThrow("crash at key-installed")
    journalStage(root, "ledger-retired")
    const newKey = bytes(memoryKeyPath(root))
    expect(newKey).not.toBe(oldKey)

    const res = rotate(root, "scheduled", { resume: true })
    expect(res.ok).toBe(true)
    expect(bytes(memoryKeyPath(root))).toBe(newKey)
    expect(bytes(join(retired(root, res), "memory-integrity.key"))).toBe(oldKey)
    expect(verifyMemory(root).ok).toBe(true)
    expect(surfaces(root).quarantine).toEqual([])
    expect(existsSync(rotationJournalPath(root))).toBe(false)
  })

  it("a crash after the ledger was installed but before the journal was removed resumes to done", () => {
    const root = seed()
    let journalAtKeyInstalled = ""
    const first = rotate(root, "scheduled", {
      onStage: (s) => {
        if (s === "key-installed") journalAtKeyInstalled = readFileSync(rotationJournalPath(root), "utf8")
      },
    })
    expect(first.ok).toBe(true)
    const key = bytes(memoryKeyPath(root))
    const ledger = bytes(memoryLedgerPath(root))
    writeFileSync(rotationJournalPath(root), journalAtKeyInstalled, { mode: 0o600 })

    const res = rotate(root, "scheduled", { resume: true })
    expect(res.ok).toBe(true)
    expect(res.interlopers).toBe(0)
    expect(bytes(memoryKeyPath(root))).toBe(key)
    expect(bytes(memoryLedgerPath(root))).toBe(ledger)
    expect(verifyMemory(root).ok).toBe(true)
    expect(existsSync(rotationJournalPath(root))).toBe(false)
  })

  it("exposure: with the staged key gone it cannot tell which key is installed, so it clears the journal and asks for a fresh rotation", () => {
    const root = seed()
    expect(() => rotate(root, "exposure", { onStage: crashAt("key-installed") })).toThrow("crash at key-installed")
    journalStage(root, "ledger-retired")

    const res = rotate(root, "exposure", { resume: true })
    expect(res.ok).toBe(false)
    expect(res.detail).toBe("interrupted after the ledger was retired; the staged key is gone; journal cleared; run the rotation again")
    expect(existsSync(rotationJournalPath(root))).toBe(false)
    expect(existsSync(memoryLedgerPath(root))).toBe(false)

    const again = rotateMemoryKey(root, { mode: "exposure", now: new Date(NOW.getTime() + 60_000), env: {} })
    expect(again.ok).toBe(true)
    expect(surfaces(root)).toMatchObject({ ledgerPresent: false, quarantine: [] })
  })
})

describe("a FIFO at a recorded path neither hangs the rotation nor is read", () => {
  // A helper opens the FIFO for writing after 3 s, which gives a blocked reader EOF, so a
  // regression shows as elapsed time rather than a hung test.
  function plantFifo(path: string): void {
    rmSync(path)
    execFileSync("mkfifo", [path])
    spawn("timeout", ["10", "sh", "-c", 'sleep 3; : > "$0"', path], { stdio: "ignore", detached: true }).unref()
  }

  function timed(f: () => RotationResult): { readonly res: RotationResult; readonly blocked: boolean } {
    const t0 = Date.now()
    const res = f()
    return { res, blocked: Date.now() - t0 > 2000 }
  }

  it("at staging: the rotation refuses promptly, naming the path as changed, and changes nothing", { timeout: 15000 }, () => {
    const root = seed()
    const key = bytes(memoryKeyPath(root))
    const ledger = bytes(memoryLedgerPath(root))
    plantFifo(join(root, "tasks/lessons.md"))
    const { res, blocked } = timed(() => rotate(root, "scheduled"))
    expect({ blocked, ok: res.ok, detail: res.detail }).toEqual({
      blocked: false,
      ok: false,
      detail: "refused: 1 recorded surface file(s) missing or changed since their record, first tasks/lessons.md",
    })
    expectUntouched(root, key, ledger)
  })

  it("after the swap: completion counts it as drifted and returns promptly", { timeout: 15000 }, () => {
    const root = seed()
    const { res, blocked } = timed(() =>
      rotate(root, "scheduled", {
        onStage: (s) => {
          if (s === "key-installed") plantFifo(join(root, "tasks/lessons.md"))
        },
      })
    )
    expect({ blocked, ok: res.ok, drifted: res.drifted }).toEqual({ blocked: false, ok: true, drifted: 1 })
    expect(existsSync(rotationJournalPath(root))).toBe(false)
  })

  it("on resume after a crash at key-installed: it completes promptly and counts it as drifted", { timeout: 15000 }, () => {
    const root = seed()
    expect(() => rotate(root, "scheduled", { onStage: crashAt("key-installed") })).toThrow("crash at key-installed")
    plantFifo(join(root, "tasks/lessons.md"))
    const { res, blocked } = timed(() => rotate(root, "scheduled", { resume: true }))
    expect({ blocked, ok: res.ok, drifted: res.drifted }).toEqual({ blocked: false, ok: true, drifted: 1 })
    expect(existsSync(rotationJournalPath(root))).toBe(false)
  })

  it("a directory at a recorded path is counted as changed, not read", () => {
    const root = seed()
    rmSync(join(root, "tasks/lessons.md"))
    mkdirSync(join(root, "tasks/lessons.md"))
    expect(rotate(root, "scheduled").detail).toBe("refused: 1 recorded surface file(s) missing or changed since their record, first tasks/lessons.md")
  })

  it("an unchanged recorded file reached through a link is rotated, as attest and the verifier accept it", () => {
    const root = mkdtempSync(join(tmpdir(), "nomark-defend-"))
    roots.push(root)
    mkdirSync(join(root, "tasks"), { recursive: true })
    mkdirSync(join(root, "docs"), { recursive: true })
    writeFileSync(join(root, "docs/lessons.md"), "# lessons\n")
    symlinkSync("../docs/lessons.md", join(root, "tasks/lessons.md"))
    attestMemory(root, { announce: () => undefined })
    const res = rotate(root, "scheduled")
    expect({ ok: res.ok, carried: res.carried, drifted: res.drifted }).toEqual({ ok: true, carried: 1, drifted: 0 })
    expect(surfaces(root).quarantine).toEqual([])
  })
})

describe("a FIFO or a directory at one of the rotation's own paths neither hangs it nor throws", () => {
  function fifoAt(path: string): void {
    rmSync(path, { force: true })
    execFileSync("mkfifo", [path])
    spawn("timeout", ["10", "sh", "-c", 'sleep 3; : > "$0"', path], { stdio: "ignore", detached: true }).unref()
  }

  function prompt(f: () => RotationResult): RotationResult {
    const t0 = Date.now()
    const res = f()
    expect(Date.now() - t0).toBeLessThan(2000)
    return res
  }

  it("a FIFO at the journal: resume returns promptly, removes it and says to run again", { timeout: 15000 }, () => {
    const root = seed()
    fifoAt(rotationJournalPath(root))
    const res = prompt(() => rotate(root, "scheduled", { resume: true }))
    expect(res.ok).toBe(false)
    expect(res.detail).toContain("journal removed; run the rotation again")
    expect(existsSync(rotationJournalPath(root))).toBe(false)
    expect(rotate(root, "scheduled").ok).toBe(true)
  })

  it("a directory at the journal: resume names it to delete instead of throwing", () => {
    const root = seed()
    mkdirSync(rotationJournalPath(root))
    const res = rotate(root, "scheduled", { resume: true })
    expect(res.ok).toBe(false)
    expect(res.detail).toContain("delete .nomark/private/rotation.json by name")
  })

  it("a FIFO at the staged key: resume stops promptly and never reinstalls the old key", { timeout: 15000 }, () => {
    const root = seed()
    expect(() => rotate(root, "scheduled", { onStage: crashAt("ledger-retired") })).toThrow("crash at ledger-retired")
    const key = bytes(memoryKeyPath(root))
    fifoAt(join(root, ".nomark/private/.rotation-new.key"))
    const res = prompt(() => rotate(root, "scheduled", { resume: true }))
    expect(res.ok).toBe(false)
    expect(res.detail).toContain("cannot resume")
    expect(bytes(memoryKeyPath(root))).toEqual(key)
  })

  it("a FIFO at the staged ledger: resume stops promptly", { timeout: 15000 }, () => {
    const root = seed()
    expect(() => rotate(root, "scheduled", { onStage: crashAt("key-installed") })).toThrow("crash at key-installed")
    fifoAt(join(root, ".nomark/private/.rotation-new.jsonl"))
    const res = prompt(() => rotate(root, "scheduled", { resume: true }))
    expect(res.ok).toBe(false)
    expect(res.detail).toContain("cannot resume")
  })

  it.each([
    ["key", memoryKeyPath],
    ["ledger", memoryLedgerPath],
  ])("a FIFO at the %s refuses a rotation promptly", { timeout: 15000 }, (_what, pathOf) => {
    const root = seed()
    fifoAt(pathOf(root))
    for (const mode of ["scheduled", "exposure"] as const) {
      const res = prompt(() => rotate(root, mode))
      expect(res.ok).toBe(false)
      expect(res.detail).toContain("not a regular file")
    }
    expect(existsSync(rotationJournalPath(root))).toBe(false)
  })
})

describe("every crash or refusal state names a way forward", () => {
  it("an empty journal with nothing staged: resume removes it and a fresh rotation then works", () => {
    const root = seed()
    writeFileSync(rotationJournalPath(root), "")
    const key = bytes(memoryKeyPath(root))
    const fresh = rotate(root, "scheduled")
    expect(fresh.ok).toBe(false)
    expect(fresh.detail).toContain(".nomark/private/rotation.json")
    const res = rotate(root, "scheduled", { resume: true })
    expect(res.ok).toBe(false)
    expect(res.detail).toBe(
      "the rotation journal was empty or malformed and no staged files remain, so no swap was left half done; journal removed; run the rotation again"
    )
    expect(existsSync(rotationJournalPath(root))).toBe(false)
    expect(bytes(memoryKeyPath(root))).toBe(key)
    expect(rotate(root, "scheduled").ok).toBe(true)
  })

  it("a malformed journal with staged files left: resume keeps everything and names the files to delete", () => {
    const root = seed()
    const oldKey = bytes(memoryKeyPath(root))
    expect(() => rotate(root, "scheduled", { onStage: crashAt("ledger-retired") })).toThrow("crash at ledger-retired")
    writeFileSync(rotationJournalPath(root), "{")
    const res = rotate(root, "scheduled", { resume: true })
    expect(res.ok).toBe(false)
    expect(res.detail).toBe(
      "cannot resume: the rotation journal is unreadable or malformed; restore from the retired copy by hand, then delete .nomark/private/rotation.json; the next rotation removes the staged files"
    )
    expect(existsSync(rotationJournalPath(root))).toBe(true)
    expect(existsSync(priv(root, ".rotation-new.key"))).toBe(true)
    expect(bytes(memoryKeyPath(root))).toBe(oldKey)
  })

  it("after cannot-resume and the journal is deleted, a fresh rotation clears the stale staged files and works", () => {
    const root = seed()
    expect(() => rotate(root, "scheduled", { onStage: crashAt("ledger-retired") })).toThrow("crash at ledger-retired")
    appendFileSync(priv(root, ".rotation-new.jsonl"), "x")
    const resumed = rotate(root, "scheduled", { resume: true })
    expect(resumed.detail).toBe(CANNOT_RESUME)
    rmSync(rotationJournalPath(root))
    const fresh = rotateMemoryKey(root, { mode: "scheduled", now: new Date(NOW.getTime() + 86_400_000), env: {} })
    expect(fresh.ok).toBe(true)
    expect(existsSync(priv(root, ".rotation-new.key"))).toBe(false)
    expect(existsSync(priv(root, ".rotation-new.jsonl"))).toBe(false)
    expect(surfaces(root).quarantine).toEqual([])
  })

  it("stale staged files that cannot be removed refuse the rotation by name and change nothing", () => {
    const root = seed()
    mkdirSync(priv(root, ".rotation-new.key"))
    writeFileSync(join(priv(root, ".rotation-new.key"), "x"), "x")
    const key = bytes(memoryKeyPath(root))
    const ledger = bytes(memoryLedgerPath(root))
    const res = rotate(root, "scheduled")
    expect(res.ok).toBe(false)
    expect(res.detail).toBe(
      "refused: staged files from an abandoned rotation could not be removed; delete .nomark/private/.rotation-new.key and .nomark/private/.rotation-new.jsonl, then run the rotation again"
    )
    expect(bytes(memoryKeyPath(root))).toBe(key)
    expect(bytes(memoryLedgerPath(root))).toBe(ledger)
    expect(existsSync(rotationJournalPath(root))).toBe(false)
    expect(existsSync(priv(root, "retired"))).toBe(false)
  })
})
