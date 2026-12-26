// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// What a check could not look at is said, and named by rule, never counted clean.
import { execFileSync } from "node:child_process"
import { mkdirSync, mkdtempSync, renameSync, rmSync, symlinkSync, truncateSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { afterEach, describe, expect, it } from "vitest"
import { attestMemory } from "../../memory/attest.js"
import { memoryLedgerPath } from "../../memory/ledger.js"
import { checkKeyHygiene } from "../checks/key-hygiene.js"
import { checkLedgerIntegrity } from "../checks/ledger-integrity.js"
import { checkSecretExposure } from "../checks/secret-exposure.js"
import { discoverEstate } from "../discover.js"
import { emptyState } from "../graph.js"
import type { Asset, CheckContext, CheckOutcome } from "../types.js"

const NOW = new Date("2026-12-01T00:00:00.000Z")
const MEMORY_KEY = ".nomark/private/memory-integrity.key"
const roots: string[] = []

afterEach(() => {
  for (const r of roots.splice(0)) rmSync(r, { recursive: true, force: true })
})

function root(): string {
  const dir = mkdtempSync(join(tmpdir(), "nomark-defend-"))
  roots.push(dir)
  return dir
}

function put(base: string, rel: string, body = "x"): void {
  mkdirSync(dirname(join(base, rel)), { recursive: true })
  writeFileSync(join(base, rel), body)
}

function git(base: string, ...args: string[]): void {
  execFileSync("git", ["-c", "commit.gpgsign=false", "-c", "user.email=defend@test.invalid", "-c", "user.name=defend", ...args], { cwd: base, stdio: "ignore" })
}

function repo(): string {
  const r = root()
  git(r, "init", "-q")
  return r
}

function commit(base: string, ...paths: string[]): void {
  git(base, "add", "-f", "--", ...paths)
  git(base, "commit", "-q", "-m", "t")
}

function keyAsset(key: string, isSymlink = false): Asset {
  const ts = NOW.toISOString()
  return { kind: "key", key, attrs: { mode: "0600", mtime_ms: NOW.getTime() - 86_400_000, is_symlink: isSymlink }, id: `key:${key}`, first_seen: ts, last_seen: ts }
}

function ctx(r: string, assets: readonly Asset[] = []): CheckContext {
  return { root: r, now: NOW, maxKeyAgeDays: 90, advisoriesPath: null, state: { ...emptyState(), assets } }
}

function secret(): string {
  return ["AK", "IA", "QZ7X", "K2M9", "P4L8", "W3RT"].join("")
}

function files(o: CheckOutcome): readonly (string | undefined)[] {
  return o.findings.map((f) => f.asset_keys[0])
}

describe("checkSecretExposure: what it could not scan is said", () => {
  it("names the tracked file in the finding", () => {
    const r = repo()
    put(r, "config/app.txt", `id ${secret()}\n`)
    commit(r, "config/app.txt")
    const o = checkSecretExposure(ctx(r))
    expect(o.findings[0]?.summary).toContain("1 secret-shaped value(s) in config/app.txt; detectors: ")
    expect(o.skipped).toBeNull()
    expect(o.unjudged).toBeUndefined()
  })

  it("a tracked file over the per-file limit makes the result partial", () => {
    const r = repo()
    put(r, "big.txt", `id ${secret()}\n${"x".repeat(200)}\n`)
    put(r, "small.txt", `id ${secret()}\n`)
    commit(r, "big.txt", "small.txt")
    const o = checkSecretExposure(ctx(r), { maxFileBytes: 100, maxFiles: 10, maxTotalBytes: 10_000 })
    expect(files(o)).toEqual(["small.txt"])
    expect(o.skipped).toBe("partial: 1 tracked file(s) over 100 bytes were not scanned: big.txt")
    expect(o.unjudged).toEqual(["secret-in-tracked-file"])
  })

  it("does not read a tracked path through a linked directory, and says it could not look", () => {
    const r = repo()
    put(r, "sub/creds.txt", "hello\n")
    commit(r, "sub/creds.txt")
    const outside = root()
    put(outside, "creds.txt", `id ${secret()}\n`)
    rmSync(join(r, "sub"), { recursive: true })
    symlinkSync(outside, join(r, "sub"))
    const o = checkSecretExposure(ctx(r))
    expect(files(o)).toEqual([])
    expect(o.skipped).toBe("partial: 1 tracked file(s) could not be read: sub/creds.txt")
    expect(o.unjudged).toEqual(["secret-in-tracked-file"])
  })

  it("a tracked link is not content: it is skipped, and its target is scanned under its own name", () => {
    const r = repo()
    put(r, "real.txt", `id ${secret()}\n`)
    symlinkSync("real.txt", join(r, "alias.txt"))
    commit(r, "real.txt", "alias.txt")
    const o = checkSecretExposure(ctx(r))
    expect(files(o)).toEqual(["real.txt"])
    expect(o.skipped).toBeNull()
  })

  it("a tracked file deleted from the work tree only was not read: the rule stays unjudged", () => {
    const r = repo()
    put(r, "gone.txt", `id ${secret()}\n`)
    commit(r, "gone.txt")
    rmSync(join(r, "gone.txt"))
    const o = checkSecretExposure(ctx(r))
    expect(files(o)).toEqual([])
    expect(o.skipped).toBe("partial: 1 tracked file(s) could not be read: gone.txt")
    expect(o.unjudged).toEqual(["secret-in-tracked-file"])
  })

  it("a tracked file replaced by a link or a FIFO in the work tree was not read", () => {
    const r = repo()
    put(r, "a.txt", `id ${secret()}\n`)
    put(r, "b.txt", "plain\n")
    commit(r, "a.txt", "b.txt")
    const outside = root()
    put(outside, "a.txt", `id ${secret()}\n`)
    rmSync(join(r, "a.txt"))
    symlinkSync(join(outside, "a.txt"), join(r, "a.txt"))
    rmSync(join(r, "b.txt"))
    execFileSync("mkfifo", [join(r, "b.txt")])
    const o = checkSecretExposure(ctx(r))
    expect(files(o)).toEqual([])
    expect(o.skipped).toBe("partial: 2 tracked file(s) could not be read: a.txt, b.txt")
    expect(o.unjudged).toEqual(["secret-in-tracked-file"])
  })

  it("names the first few files it could not read, then a count", () => {
    const r = repo()
    const names = ["a.txt", "b.txt", "c.txt", "d.txt", "e.txt"]
    for (const n of names) put(r, n, "plain\n")
    commit(r, ...names)
    for (const n of names) rmSync(join(r, n))
    expect(checkSecretExposure(ctx(r)).skipped).toBe("partial: 5 tracked file(s) could not be read: a.txt, b.txt, c.txt and 2 more")
  })

  it("scans tracked files under node_modules like any other", () => {
    const r = repo()
    put(r, "node_modules/creds.txt", `id ${secret()}\n`)
    put(r, "pkg/node_modules/creds.txt", `id ${secret()}\n`)
    commit(r, "node_modules/creds.txt", "pkg/node_modules/creds.txt")
    const o = checkSecretExposure(ctx(r))
    expect([...files(o)].sort()).toEqual(["node_modules/creds.txt", "pkg/node_modules/creds.txt"])
    expect(o.skipped).toBeNull()
  })

  it("a submodule holds no content of this repository: it is skipped and is not a partial look", () => {
    const r = repo()
    put(r, "readme.txt", "x\n")
    put(r, "vendor/lib/inner.txt", "x\n")
    git(join(r, "vendor/lib"), "init", "-q")
    commit(join(r, "vendor/lib"), "inner.txt")
    commit(r, "readme.txt", "vendor/lib")
    const o = checkSecretExposure(ctx(r))
    expect(o.findings).toEqual([])
    expect(o.skipped).toBeNull()
  })
})

describe("a linked leaf hides nothing else; a linked directory hides what is under it", () => {
  function linkedEnv(): Asset {
    const ts = NOW.toISOString()
    return { kind: "secret-store", key: ".env", attrs: { mode: "0777", is_symlink: true }, id: "secret-store:.env", first_seen: ts, last_seen: ts }
  }

  function stateDir(key: string, attrs: Asset["attrs"]): Asset {
    const ts = NOW.toISOString()
    return { kind: "state-dir", key, attrs: { mode: "0700", ...attrs }, id: `state-dir:${key}`, first_seen: ts, last_seen: ts }
  }

  it("a linked root .env leaves every key rule judged: only its own rule is unjudged, and the path is named", () => {
    const o = checkKeyHygiene(ctx(repo(), [keyAsset(MEMORY_KEY), linkedEnv()]), "linux")
    expect(o.findings.map((f) => f.rule)).not.toContain("key-file-mode")
    expect(o.skipped).toBe("partial: not assessed through a symbolic link: .env")
    expect(o.unjudged).toEqual(["secret-store-mode"])
  })

  it("a linked private directory leaves the key rules unjudged and names the path", () => {
    const o = checkKeyHygiene(ctx(repo(), [stateDir(".nomark/private", { is_symlink: true })]), "linux")
    expect(o.findings.map((f) => f.rule)).toEqual(["private-dir-symlink"])
    expect(o.skipped).toContain(".nomark/private")
    expect(o.unjudged).toEqual(["private-dir-mode", "key-file-mode", "key-age", "key-tracked-by-git", "key-not-ignored"])
  })

  it("a linked token-vault directory leaves the vault rules unjudged and names the path", () => {
    const vault = ".nomark/private/dlp-tokenize"
    const assets = [stateDir(".nomark/private", { is_symlink: false }), stateDir(vault, { is_symlink: true })]
    const keys = checkKeyHygiene(ctx(repo(), assets), "linux")
    expect(keys.skipped).toContain(vault)
    expect(keys.unjudged).toEqual(["key-file-mode"])
    const exposure = checkSecretExposure(ctx(repo(), assets))
    expect(exposure.skipped).toContain(vault)
    expect(exposure.unjudged).toEqual(["stale-dlp-vault"])
  })
})

describe("checkKeyHygiene: git not answering is not an answer", () => {
  it("a key git will not answer for is named as not evaluated, not passed", () => {
    const r = repo()
    put(r, "readme.txt", "x\n")
    commit(r, "readme.txt")
    // .nomark is its own repository holding the key, added to the outer one as a gitlink:
    // the outer ls-files does not list the key, and check-ignore exits 128 for a path inside it.
    put(r, MEMORY_KEY, "k")
    git(join(r, ".nomark"), "init", "-q")
    commit(join(r, ".nomark"), "private/memory-integrity.key")
    git(r, "add", "--", ".nomark")
    git(r, "commit", "-q", "-m", "gitlink")
    const o = checkKeyHygiene(ctx(r, [keyAsset(MEMORY_KEY)]), "linux")
    expect(o.findings.map((f) => f.rule)).toEqual([])
    expect(o.skipped).toBe("partial: git rules not evaluated for 1 key(s): git did not answer")
    expect(o.unjudged).toEqual(["key-tracked-by-git", "key-not-ignored"])
  })

  it("a linked key is its own finding, and only the rules that read its own mode and age are unjudged", () => {
    const o = checkKeyHygiene(ctx(repo(), [keyAsset(MEMORY_KEY, true)]), "linux")
    expect(o.findings.map((f) => f.rule)).toContain("key-symlink")
    expect(o.findings.map((f) => f.rule)).not.toContain("key-age")
    expect(o.skipped).toBe(`partial: not assessed through a symbolic link: ${MEMORY_KEY}`)
    expect(o.unjudged).toEqual(["key-file-mode", "key-age"])
  })

  it("outside a git work tree only the git rules are unjudged", () => {
    const o = checkKeyHygiene(ctx(root(), [keyAsset(MEMORY_KEY)]), "linux")
    expect(o.skipped).toBe("git rules not evaluated: not a git work tree")
    expect(o.unjudged).toEqual(["key-tracked-by-git", "key-not-ignored"])
  })
})

describe("checkLedgerIntegrity: a ledger that is not a regular file is not read", () => {
  function attested(): string {
    const r = root()
    put(r, "tasks/lessons.md", "lesson\n")
    attestMemory(r, { announce: () => undefined })
    return r
  }

  it("a ledger linked to a file outside the estate is reported, not read through", () => {
    const r = attested()
    const elsewhere = join(root(), "ledger.jsonl")
    renameSync(memoryLedgerPath(r), elsewhere)
    symlinkSync(elsewhere, memoryLedgerPath(r))
    const o = checkLedgerIntegrity(ctx(r), {})
    expect(o.findings.map((f) => f.rule)).toEqual(["memory-ledger-not-regular"])
    expect(o.skipped).toBe("partial: the memory-integrity ledger was not read")
    expect(o.unjudged).toEqual(["memory-ledger-chain", "memory-ledger-rollback", "memory-ledger-key-missing"])
  })

  it("a FIFO at the ledger path is reported and does not hang the check", () => {
    const r = attested()
    rmSync(memoryLedgerPath(r))
    execFileSync("mkfifo", [memoryLedgerPath(r)])
    expect(checkLedgerIntegrity(ctx(r), {}).findings.map((f) => f.rule)).toEqual(["memory-ledger-not-regular"])
  })

  it("a ledger over the size bound is reported and not read", () => {
    const r = attested()
    truncateSync(memoryLedgerPath(r), 64 * 1024 * 1024 + 1)
    const o = checkLedgerIntegrity(ctx(r), {})
    expect(o.findings.map((f) => f.rule)).toEqual(["memory-ledger-not-regular"])
    expect(o.unjudged).toEqual(["memory-ledger-chain", "memory-ledger-rollback", "memory-ledger-key-missing"])
  })

  it("an ordinary ledger still verifies clean", () => {
    const o = checkLedgerIntegrity(ctx(attested()), {})
    expect(o).toEqual({ check: "ledger-integrity", ran: true, findings: [], skipped: null })
  })
})

describe("discoverEstate: a link where a listed directory should be", () => {
  function listed(r: string): readonly string[] {
    return discoverEstate(r).map((a) => `${a.kind}:${a.key}:${String(a.attrs["is_symlink"])}`)
  }

  it("lists a linked .nomark instead of reporting an empty estate", () => {
    const r = root()
    const outside = root()
    put(outside, "private/memory-integrity.key", "k")
    symlinkSync(outside, join(r, ".nomark"))
    expect(listed(r)).toEqual(["state-dir:.nomark:true"])
  })

  it("lists a linked token-vault directory", () => {
    const r = root()
    mkdirSync(join(r, ".nomark/private"), { recursive: true })
    symlinkSync(root(), join(r, ".nomark/private/dlp-tokenize"))
    expect(listed(r)).toEqual(["state-dir:.nomark/private:false", "state-dir:.nomark/private/dlp-tokenize:true"])
  })

  it("the key check turns a listed link into a finding and a partial look", () => {
    const r = root()
    symlinkSync(root(), join(r, ".nomark"))
    const ts = NOW.toISOString()
    const assets = discoverEstate(r).map((a) => ({ ...a, id: a.key, first_seen: ts, last_seen: ts }))
    const o = checkKeyHygiene(ctx(r, assets), "linux")
    expect(o.findings.map((f) => `${f.rule}:${f.asset_keys[0] ?? ""}`)).toEqual(["private-dir-symlink:.nomark"])
    expect(o.skipped).toContain("partial: nothing under .nomark was assessed")
  })

  it("does not look for the token vault through a linked private directory", () => {
    const r = root()
    const outside = root()
    put(outside, "dlp-tokenize/v.json", "{}")
    mkdirSync(join(r, ".nomark"))
    symlinkSync(outside, join(r, ".nomark/private"))
    expect(listed(r)).toEqual(["state-dir:.nomark/private:true"])
  })
})
