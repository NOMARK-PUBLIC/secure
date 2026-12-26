// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, readlinkSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs"
import { hostname, tmpdir } from "node:os"
import { join } from "node:path"
import { afterEach, describe, expect, it, vi } from "vitest"
import {
  DefendLockError,
  DefendStateError,
  addIntents,
  applyCheckOutcome,
  assetId,
  defendDir,
  emptyState,
  intentId,
  loadState,
  prepareRun,
  saveState,
  setMemoryLedgerAnchor,
  setWeakness,
  statePath,
  transitionIntent,
  upsertAssets,
  weaknessId,
  withStateLock,
} from "../graph.js"
import { DefendFileError } from "../files.js"
import { DEFEND_DIR, LOCK_FILENAME, MAX_REMEDIATION_ATTEMPTS } from "../types.js"
import type { CheckOutcome, DefendState, Finding, Intent, Weakness } from "../types.js"

const T0 = "2026-12-01T00:00:00.000Z"
const T1 = "2026-12-02T00:00:00.000Z"
const T2 = "2026-12-03T00:00:00.000Z"
const roots: string[] = []

function root(): string {
  const dir = mkdtempSync(join(tmpdir(), "nomark-defend-"))
  roots.push(dir)
  return dir
}

afterEach(() => {
  for (const dir of roots.splice(0)) rmSync(dir, { recursive: true, force: true })
})

function finding(over: Partial<Finding> = {}): Finding {
  return {
    check: "key-hygiene",
    rule: "key-file-mode",
    severity: "high",
    asset_keys: [".nomark/private/key"],
    summary: "key file is group-readable",
    remediation: "fs-harden",
    escalation: null,
    ...over,
  }
}

function outcome(findings: readonly Finding[], over: Partial<CheckOutcome> = {}): CheckOutcome {
  return { check: "key-hygiene", ran: true, findings, skipped: null, ...over }
}

function intent(over: Partial<Intent> = {}): Intent {
  return { id: "int:a", action: "assess", check: "key-hygiene", weakness_id: null, asset_ids: [], state: "open", round: 0, detail: null, ...over }
}

function stateWith(weaknesses: readonly Weakness[]): DefendState {
  return { ...emptyState(), weaknesses }
}

function onlyWeakness(state: DefendState): Weakness {
  expect(state.weaknesses).toHaveLength(1)
  const w = state.weaknesses[0]
  if (w === undefined) throw new Error("no weakness")
  return w
}

function populated(): DefendState {
  const withAssets = upsertAssets(emptyState(), [{ kind: "key", key: ".nomark/private/key", attrs: { mode: 0o644, size: 32, x: null, y: true } }], T0)
  const withWeak = applyCheckOutcome(withAssets, outcome([finding()]), T0)
  const withIntent = addIntents(withWeak, [intent({ weakness_id: withWeak.weaknesses[0]?.id ?? null, action: "fs-harden", check: null })])
  return setMemoryLedgerAnchor(withIntent, { count: 3, head: "a".repeat(64), ts: T0 })
}

function ownPidNamespace(): string {
  try {
    return readlinkSync("/proc/self/ns/pid")
  } catch {
    return ""
  }
}

/** A lock as a process on this host and in this pid namespace writes it, unless `over` says otherwise. */
function lockText(pid: number, over: { readonly host?: string; readonly pidns?: string } = {}): string {
  return JSON.stringify({ pid, host: hostname(), pidns: ownPidNamespace(), ...over })
}

function writeRaw(dir: string, content: string): void {
  mkdirSync(defendDir(dir), { recursive: true })
  writeFileSync(statePath(dir), content)
}

describe("ids", () => {
  it("are stable, prefixed, and independent of asset order", () => {
    expect(assetId("key", "a/b")).toBe(assetId("key", "a/b"))
    expect(assetId("key", "a/b")).toMatch(/^asset:[0-9a-f]{16}$/)
    expect(assetId("key", "a/b")).not.toBe(assetId("ledger", "a/b"))
    expect(weaknessId("key-hygiene", "r", ["x", "y"])).toBe(weaknessId("key-hygiene", "r", ["y", "x"]))
    expect(weaknessId("key-hygiene", "r", ["x"])).toMatch(/^weak:[0-9a-f]{16}$/)
    expect(weaknessId("key-hygiene", "r", ["x"])).not.toBe(weaknessId("key-hygiene", "s", ["x"]))
    expect(intentId("retest", null, "weak:1", ["b", "a"])).toBe(intentId("retest", null, "weak:1", ["a", "b"]))
    expect(intentId("assess", "advisories", null, [])).toMatch(/^int:[0-9a-f]{16}$/)
    expect(intentId("assess", "advisories", null, [])).not.toBe(intentId("assess", "key-hygiene", null, []))
  })

  it("do not sort the caller's array in place", () => {
    const ids = ["z", "a"]
    weaknessId("key-hygiene", "r", ids)
    intentId("inventory", null, null, ids)
    expect(ids).toEqual(["z", "a"])
  })
})

describe("persistence", () => {
  it("loads an empty state when no file exists", () => {
    expect(loadState(root())).toEqual(emptyState())
  })

  it("round-trips a populated state with 0600 file and 0700 directory", () => {
    const dir = root()
    const state = populated()
    saveState(dir, state)
    expect(loadState(dir)).toEqual(state)
    expect(statSync(statePath(dir)).mode & 0o777).toBe(0o600)
    expect(statSync(defendDir(dir)).mode & 0o777).toBe(0o700)
    expect(readdirSync(defendDir(dir))).toEqual(["state.json"])
    saveState(dir, emptyState())
    expect(loadState(dir)).toEqual(emptyState())
  })

  it.each([
    ["an unknown intent action", (s: Record<string, unknown>): unknown => ({ ...s, intents: [{ ...intent(), action: "exfiltrate" }] })],
    ["an asset key with ..", (s: Record<string, unknown>): unknown => ({ ...s, assets: [{ id: "asset:1", kind: "key", key: "a/../../etc/passwd", attrs: {}, first_seen: T0, last_seen: T0 }] })],
    ["an absolute asset key", (s: Record<string, unknown>): unknown => ({ ...s, assets: [{ id: "asset:1", kind: "key", key: "/etc/passwd", attrs: {}, first_seen: T0, last_seen: T0 }] })],
    ["version 2", (s: Record<string, unknown>): unknown => ({ ...s, version: 2 })],
    ["a negative counter", (s: Record<string, unknown>): unknown => ({ ...s, weaknesses: [{ ...(s.weaknesses as unknown[])[0] as object, attempts: -1 }] })],
    ["a missing field", (s: Record<string, unknown>): unknown => ({ ...s, inventory_ts: undefined })],
    ["an unknown weakness state", (s: Record<string, unknown>): unknown => ({ ...s, weaknesses: [{ ...(s.weaknesses as unknown[])[0] as object, state: "ignored" }] })],
  ])("refuses a tampered state file with %s", (_name, tamper) => {
    const dir = root()
    const base = JSON.parse(JSON.stringify(populated())) as Record<string, unknown>
    writeRaw(dir, JSON.stringify(tamper(base)))
    expect(() => loadState(dir)).toThrow(DefendStateError)
  })

  it("refuses a state file that is not JSON", () => {
    const dir = root()
    writeRaw(dir, "{not json")
    expect(() => loadState(dir)).toThrow(DefendStateError)
  })

  it.each([".nomark", ".nomark/private", DEFEND_DIR])("refuses a state file reached through a linked %s, as a write does", (rel) => {
    const outside = root()
    saveState(outside, { ...emptyState(), inventory_ts: T0 })
    const dir = root()
    mkdirSync(join(dir, rel, ".."), { recursive: true })
    symlinkSync(join(outside, rel), join(dir, rel))
    expect(() => saveState(dir, emptyState())).toThrow(DefendFileError)
    expect(() => loadState(dir)).toThrow(new DefendFileError(`${rel} is a symbolic link or not a directory; the defender will not write through it`))
  })

  it("loads an empty state without creating any directory", () => {
    const dir = root()
    expect(loadState(dir)).toEqual(emptyState())
    expect(readdirSync(dir)).toEqual([])
  })
})

describe("withStateLock", () => {
  it("runs fn, returns its value, and releases the lock", () => {
    const dir = root()
    expect(withStateLock(dir, () => existsSync(join(defendDir(dir), LOCK_FILENAME)))).toBe(true)
    expect(existsSync(join(defendDir(dir), LOCK_FILENAME))).toBe(false)
  })

  it("releases the lock when fn throws", () => {
    const dir = root()
    expect(() => withStateLock(dir, () => { throw new Error("boom") })).toThrow("boom")
    expect(existsSync(join(defendDir(dir), LOCK_FILENAME))).toBe(false)
  })

  it("excludes a second holder whose process is alive", () => {
    const dir = root()
    mkdirSync(defendDir(dir), { recursive: true })
    const lock = join(defendDir(dir), LOCK_FILENAME)
    writeFileSync(lock, lockText(process.ppid))
    let ran = false
    expect(() => withStateLock(dir, () => { ran = true })).toThrow(DefendLockError)
    expect(() => withStateLock(dir, () => undefined)).toThrow(String(process.ppid))
    expect(ran).toBe(false)
    expect(readFileSync(lock, "utf8")).toBe(lockText(process.ppid))
  })

  it("takes over a lock naming its own pid that it does not hold: an earlier process with the same pid left it", () => {
    const dir = root()
    mkdirSync(defendDir(dir), { recursive: true })
    writeFileSync(join(defendDir(dir), LOCK_FILENAME), lockText(process.pid))
    expect(withStateLock(dir, () => "ran")).toBe("ran")
    expect(existsSync(join(defendDir(dir), LOCK_FILENAME))).toBe(false)
  })

  it("two takers of one stale lock: the later one does not remove the earlier one's new lock", () => {
    const dir = root()
    mkdirSync(defendDir(dir), { recursive: true })
    const lock = join(defendDir(dir), LOCK_FILENAME)
    const dead = 2147483646
    writeFileSync(lock, lockText(dead))
    // This taker has read the dead pid. Before it acts, another taker finishes: the lock now names a live process.
    const realKill = process.kill.bind(process)
    const kill = vi.spyOn(process, "kill").mockImplementation((pid: number, signal?: string | number): true => {
      if (pid !== dead) return realKill(pid, signal)
      writeFileSync(lock, lockText(process.ppid))
      throw Object.assign(new Error("kill ESRCH"), { code: "ESRCH" })
    })
    let ran = false
    try {
      expect(() => withStateLock(dir, () => { ran = true })).toThrow(DefendLockError)
    } finally {
      kill.mockRestore()
    }
    expect(ran).toBe(false)
    expect(readFileSync(lock, "utf8")).toBe(lockText(process.ppid))
    expect(existsSync(`${lock}.steal`)).toBe(false)
  })

  it("refuses while a takeover token is present, and names it", () => {
    const dir = root()
    mkdirSync(defendDir(dir), { recursive: true })
    const lock = join(defendDir(dir), LOCK_FILENAME)
    writeFileSync(lock, lockText(2147483646))
    writeFileSync(`${lock}.steal`, lockText(process.ppid))
    expect(() => withStateLock(dir, () => undefined)).toThrow(`${LOCK_FILENAME}.steal`)
    expect(readFileSync(lock, "utf8")).toBe(lockText(2147483646))
  })

  it("excludes a nested acquisition", () => {
    const dir = root()
    expect(() => withStateLock(dir, () => withStateLock(dir, () => undefined))).toThrow(DefendLockError)
  })

  it("steals a lock held by a process that is not alive", () => {
    const dir = root()
    mkdirSync(defendDir(dir), { recursive: true })
    writeFileSync(join(defendDir(dir), LOCK_FILENAME), lockText(2147483646))
    expect(withStateLock(dir, () => readFileSync(join(defendDir(dir), LOCK_FILENAME), "utf8"))).toBe(lockText(process.pid))
    expect(existsSync(join(defendDir(dir), LOCK_FILENAME))).toBe(false)
  })

  it.each([
    ["in another pid namespace, even one naming this pid", lockText(process.pid, { pidns: "pid:[1]" })],
    ["in another pid namespace, naming a pid that is not running here", lockText(2147483646, { pidns: "pid:[1]" })],
    ["on another host, naming a pid that is not running here", lockText(2147483646, { host: "another-host" })],
    ["in the old format, which says nothing of where it was taken", "2147483646"],
    ["with the identity fields missing", JSON.stringify({ pid: 2147483646 })],
  ])("never takes over a lock taken %s", (_name, text) => {
    const dir = root()
    mkdirSync(defendDir(dir), { recursive: true })
    const lock = join(defendDir(dir), LOCK_FILENAME)
    writeFileSync(lock, text)
    let ran = false
    expect(() => withStateLock(dir, () => { ran = true })).toThrow(/held by a process this one cannot see.*delete .*state\.lock/)
    expect(ran).toBe(false)
    expect(readFileSync(lock, "utf8")).toBe(text)
    expect(existsSync(`${lock}.steal`)).toBe(false)
  })

  it("refuses a lock whose holder cannot be read", () => {
    const dir = root()
    mkdirSync(defendDir(dir), { recursive: true })
    writeFileSync(join(defendDir(dir), LOCK_FILENAME), "not-a-pid")
    expect(() => withStateLock(dir, () => undefined)).toThrow(DefendLockError)
  })
})

describe("upsertAssets", () => {
  it("holds exactly the found assets and keeps first_seen", () => {
    const first = upsertAssets(emptyState(), [
      { kind: "key", key: "a", attrs: { mode: 0o600 } },
      { kind: "ledger", key: "b", attrs: {} },
    ], T0)
    const before = JSON.stringify(first)
    const second = upsertAssets(first, [{ kind: "key", key: "a", attrs: { mode: 0o644 } }], T1)
    expect(JSON.stringify(first)).toBe(before)
    expect(second.inventory_ts).toBe(T1)
    expect(second.assets).toEqual([{ id: assetId("key", "a"), kind: "key", key: "a", attrs: { mode: 0o644 }, first_seen: T0, last_seen: T1 }])
  })

  it("leaves weaknesses alone", () => {
    const s = applyCheckOutcome(emptyState(), outcome([finding()]), T0)
    expect(upsertAssets(s, [], T1).weaknesses).toBe(s.weaknesses)
  })
})

describe("applyCheckOutcome", () => {
  const assets = upsertAssets(emptyState(), [{ kind: "key", key: ".nomark/private/key", attrs: {} }], T0)

  it("returns state unchanged when the check did not run", () => {
    const s = applyCheckOutcome(assets, outcome([finding()]), T0)
    const before = JSON.stringify(s)
    expect(applyCheckOutcome(s, outcome([], { ran: false, skipped: "no access" }), T1)).toBe(s)
    expect(JSON.stringify(s)).toBe(before)
  })

  it("anchors to the state asset id, or path: when the asset is unknown", () => {
    const s = applyCheckOutcome(assets, outcome([finding({ asset_keys: [".nomark/private/key", "other/file"] })]), T0)
    const w = onlyWeakness(s)
    expect([...w.asset_ids].sort()).toEqual([assetId("key", ".nomark/private/key"), "path:other/file"].sort())
    expect(w.id).toBe(weaknessId("key-hygiene", "key-file-mode", w.asset_ids))
  })

  it("adds a new weakness open with a remediation, escalated without", () => {
    const s = applyCheckOutcome(assets, outcome([finding(), finding({ rule: "key-age", remediation: null, escalation: "rotate by hand" })]), T0)
    expect(s.weaknesses.map((w) => [w.rule, w.state, w.attempts, w.regressions, w.first_seen, w.last_seen])).toEqual([
      ["key-file-mode", "open", 0, 0, T0, T0],
      ["key-age", "escalated", 0, 0, T0, T0],
    ])
    expect(assets.weaknesses).toEqual([])
  })

  it("reopens a verified weakness that came back and counts the regression", () => {
    const s = applyCheckOutcome(assets, outcome([finding()]), T0)
    const id = onlyWeakness(s).id
    const verified = setWeakness(s, id, { state: "verified", attempts: 1 })
    const back = onlyWeakness(applyCheckOutcome(verified, outcome([finding()]), T1))
    expect(back).toMatchObject({ state: "open", regressions: 1, attempts: 1, first_seen: T0, last_seen: T1 })
  })

  it("escalates a verified weakness that came back with its attempts spent", () => {
    const s = applyCheckOutcome(assets, outcome([finding()]), T0)
    const id = onlyWeakness(s).id
    const spent = setWeakness(s, id, { state: "verified", attempts: MAX_REMEDIATION_ATTEMPTS })
    expect(onlyWeakness(applyCheckOutcome(spent, outcome([finding()]), T1))).toMatchObject({ state: "escalated", regressions: 1 })
  })

  it("escalates a verified weakness that came back with no remediation", () => {
    const s = applyCheckOutcome(assets, outcome([finding()]), T0)
    const verified = setWeakness(s, onlyWeakness(s).id, { state: "verified" })
    expect(onlyWeakness(applyCheckOutcome(verified, outcome([finding({ remediation: null })]), T1))).toMatchObject({ state: "escalated", regressions: 1 })
  })

  it("keeps a remediated weakness waiting for its retest, described as the check sees it now", () => {
    const s = applyCheckOutcome(assets, outcome([finding()]), T0)
    const remediated = setWeakness(s, onlyWeakness(s).id, { state: "remediated", attempts: 1 })
    const after = onlyWeakness(applyCheckOutcome(remediated, outcome([finding({ severity: "critical", summary: "changed" })]), T1))
    expect(after).toEqual({ ...onlyWeakness(remediated), severity: "critical", summary: "changed", last_seen: T1 })
  })

  it.each(["open", "escalated", "verified", "remediated"] as const)(
    "replaces what a stored %s record says with what the check reports, keeping only its history",
    (state) => {
      const s = applyCheckOutcome(assets, outcome([finding()]), T0)
      const real = onlyWeakness(s)
      const edited: Weakness = {
        ...real,
        state,
        check: "advisories",
        rule: "other-rule",
        asset_ids: ["path:somewhere/else"],
        remediation: "rotate-memory-key",
        escalation: "stored text",
        attempts: 1,
      }
      const after = onlyWeakness(applyCheckOutcome({ ...s, weaknesses: [edited] }, outcome([finding()]), T1))
      expect(after).toMatchObject({
        id: real.id,
        check: "key-hygiene",
        rule: "key-file-mode",
        asset_ids: real.asset_ids,
        remediation: "fs-harden",
        escalation: null,
        attempts: 1,
        first_seen: T0,
        last_seen: T1,
      })
    },
  )

  it("refreshes an open weakness and escalates it once attempts are spent", () => {
    const s = applyCheckOutcome(assets, outcome([finding()]), T0)
    const id = onlyWeakness(s).id
    const refreshed = onlyWeakness(applyCheckOutcome(s, outcome([finding({ severity: "critical", summary: "worse" })]), T1))
    expect(refreshed).toMatchObject({ state: "open", severity: "critical", summary: "worse", first_seen: T0, last_seen: T1, regressions: 0 })
    const spent = setWeakness(s, id, { attempts: MAX_REMEDIATION_ATTEMPTS })
    expect(onlyWeakness(applyCheckOutcome(spent, outcome([finding()]), T1)).state).toBe("escalated")
  })

  it("reopens an escalated weakness once a remediation exists", () => {
    const s = applyCheckOutcome(assets, outcome([finding({ remediation: null, escalation: "owner" })]), T0)
    expect(onlyWeakness(s).state).toBe("escalated")
    const after = onlyWeakness(applyCheckOutcome(s, outcome([finding()]), T1))
    expect(after).toMatchObject({ state: "open", remediation: "fs-harden", escalation: null, last_seen: T1 })
  })

  it("verifies unreported open and escalated weaknesses of this check only", () => {
    let s = applyCheckOutcome(assets, outcome([
      finding({ rule: "r-open" }),
      finding({ rule: "r-esc", remediation: null }),
      finding({ rule: "r-rem" }),
      finding({ rule: "r-ver" }),
    ]), T0)
    s = applyCheckOutcome(s, outcome([finding({ check: "advisories", rule: "adv" })], { check: "advisories" }), T0)
    const byRule = (st: DefendState, rule: string): Weakness | undefined => st.weaknesses.find((w) => w.rule === rule)
    s = setWeakness(s, byRule(s, "r-rem")?.id ?? "", { state: "remediated" })
    s = setWeakness(s, byRule(s, "r-ver")?.id ?? "", { state: "verified" })
    const after = applyCheckOutcome(s, outcome([]), T1)
    expect(Object.fromEntries(after.weaknesses.map((w) => [w.rule, w.state]))).toEqual({
      "r-open": "verified",
      "r-esc": "verified",
      "r-rem": "remediated",
      "r-ver": "verified",
      adv: "open",
    })
    expect(byRule(after, "r-open")?.last_seen).toBe(T0)
  })
})

describe("intents", () => {
  it("adds intents and rejects a duplicate of a live intent or inside the batch", () => {
    const s = addIntents(emptyState(), [intent({ id: "int:a" })])
    expect(s.intents.map((i) => i.id)).toEqual(["int:a"])
    expect(() => addIntents(s, [intent({ id: "int:a" })])).toThrow(DefendStateError)
    expect(() => addIntents(emptyState(), [intent({ id: "int:b" }), intent({ id: "int:b" })])).toThrow(DefendStateError)
    const awaiting = transitionIntent(s, "int:a", "open", "awaiting_approval")
    expect(() => addIntents(awaiting, [intent({ id: "int:a" })])).toThrow(DefendStateError)
  })

  it("replaces a finished intent that shares the id of a new one", () => {
    const done = transitionIntent(transitionIntent(addIntents(emptyState(), [intent()]), "int:a", "open", "running"), "int:a", "running", "applied")
    const again = addIntents(done, [intent({ round: 1 })])
    expect(again.intents).toEqual([intent({ round: 1 })])
  })

  it("transitions by compare-and-set and records detail", () => {
    const s = addIntents(emptyState(), [intent()])
    const running = transitionIntent(s, "int:a", "open", "running")
    expect(s.intents[0]?.state).toBe("open")
    expect(running.intents[0]?.state).toBe("running")
    expect(transitionIntent(running, "int:a", "running", "failed", "2 files unchanged").intents[0]).toMatchObject({ state: "failed", detail: "2 files unchanged" })
    expect(() => transitionIntent(running, "int:a", "open", "running")).toThrow(DefendStateError)
    expect(() => transitionIntent(running, "int:missing", "open", "running")).toThrow(DefendStateError)
  })

  it("prepareRun reopens running, drops finished, keeps open and awaiting_approval", () => {
    const s: DefendState = {
      ...emptyState(),
      intents: [
        intent({ id: "int:open", state: "open" }),
        intent({ id: "int:run", state: "running" }),
        intent({ id: "int:wait", state: "awaiting_approval" }),
        intent({ id: "int:ok", state: "applied" }),
        intent({ id: "int:bad", state: "failed" }),
        intent({ id: "int:no", state: "refused" }),
      ],
    }
    expect(prepareRun(s).intents.map((i) => [i.id, i.state])).toEqual([
      ["int:open", "open"],
      ["int:run", "open"],
      ["int:wait", "awaiting_approval"],
    ])
    expect(s.intents).toHaveLength(6)
  })
})

describe("setWeakness and setMemoryLedgerAnchor", () => {
  it("patches a known weakness and throws for an unknown id", () => {
    const s = applyCheckOutcome(emptyState(), outcome([finding()]), T0)
    const w = onlyWeakness(s)
    const patched = onlyWeakness(setWeakness(s, w.id, { state: "remediated", attempts: 1, escalation: "x" }))
    expect(patched).toEqual({ ...w, state: "remediated", attempts: 1, escalation: "x" })
    expect(onlyWeakness(s)).toEqual(w)
    expect(() => setWeakness(s, "weak:none", { state: "verified" })).toThrow(DefendStateError)
  })

  it("sets and clears the anchor", () => {
    const anchor = { count: 1, head: "b".repeat(64), ts: T2 }
    const s = setMemoryLedgerAnchor(stateWith([]), anchor)
    expect(s.memory_ledger_anchor).toEqual(anchor)
    expect(setMemoryLedgerAnchor(s, null).memory_ledger_anchor).toBeNull()
  })
})

describe("applyCheckOutcome: a partial look", () => {
  const assets = upsertAssets(emptyState(), [{ kind: "key", key: ".nomark/private/key", attrs: {} }], T0)

  it("closes nothing it did not report when the check could not look everywhere", () => {
    const s = applyCheckOutcome(assets, outcome([finding({ rule: "r-open" }), finding({ rule: "r-esc", remediation: null })]), T0)
    const after = applyCheckOutcome(s, outcome([], { skipped: "partial: scan caps reached after 10 files" }), T1)
    expect(after.weaknesses.map((w) => `${w.rule}:${w.state}`).sort()).toEqual(["r-esc:escalated", "r-open:open"])
  })

  it("still records what a partial look did find", () => {
    const after = applyCheckOutcome(assets, outcome([finding()]), T0)
    const again = applyCheckOutcome(after, outcome([finding({ rule: "second" })], { skipped: "partial" }), T1)
    expect(again.weaknesses.map((w) => `${w.rule}:${w.state}`).sort()).toEqual(["key-file-mode:open", "second:open"])
  })
})
