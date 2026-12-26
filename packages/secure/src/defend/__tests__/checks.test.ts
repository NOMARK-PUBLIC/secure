// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { execFileSync } from "node:child_process"
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { afterEach, describe, expect, it } from "vitest"
import { attestMemory } from "../../memory/attest.js"
import { memoryKeyPath } from "../../memory/key.js"
import { memoryLedgerPath } from "../../memory/ledger.js"
import { checkKeyHygiene } from "../checks/key-hygiene.js"
import { checkLedgerIntegrity, currentMemoryLedgerAnchor } from "../checks/ledger-integrity.js"
import { checkSecretExposure } from "../checks/secret-exposure.js"
import type { Asset, AssetKind, CheckContext, CheckOutcome, Finding, MemoryLedgerAnchor } from "../types.js"

const NOW = new Date("2026-12-01T00:00:00.000Z")
const DAY = 86_400_000
const MEMORY_KEY = ".nomark/private/memory-integrity.key"
const LEDGER = ".nomark/private/memory-integrity.jsonl"
const roots: string[] = []

function root(): string {
  const dir = mkdtempSync(join(tmpdir(), "nomark-defend-"))
  roots.push(dir)
  return dir
}

function put(base: string, rel: string, body: string | Buffer = "x"): void {
  const p = join(base, rel)
  mkdirSync(dirname(p), { recursive: true })
  writeFileSync(p, body)
}

function git(base: string, ...args: string[]): void {
  execFileSync("git", ["-c", "commit.gpgsign=false", ...args], { cwd: base, stdio: "ignore" })
}

function repo(): string {
  const r = root()
  git(r, "init", "-q")
  git(r, "config", "user.email", "defend@test.invalid")
  git(r, "config", "user.name", "defend test")
  return r
}

function commit(base: string, ...paths: string[]): void {
  git(base, "add", "-f", "--", ...paths)
  git(base, "commit", "-q", "-m", "t")
}

function asset(kind: AssetKind, key: string, attrs: Asset["attrs"] = {}): Asset {
  return { kind, key, attrs, id: `${kind}:${key}`, first_seen: NOW.toISOString(), last_seen: NOW.toISOString() }
}

function keyAsset(key: string, over: Partial<{ mode: string; mtime_ms: number; is_symlink: boolean }> = {}): Asset {
  return asset("key", key, { mode: "0600", mtime_ms: NOW.getTime() - DAY, is_symlink: false, ...over })
}

function ctx(r: string, assets: readonly Asset[] = [], anchor: MemoryLedgerAnchor | null = null): CheckContext {
  return {
    root: r,
    now: NOW,
    maxKeyAgeDays: 90,
    advisoriesPath: null,
    state: {
      version: 1,
      assets,
      weaknesses: [],
      intents: [],
      inventory_ts: null,
      memory_ledger_anchor: anchor,
      not_assessed: [],
    },
  }
}

function rules(o: CheckOutcome): readonly string[] {
  return o.findings.map((f) => f.rule)
}

function only(o: CheckOutcome, rule: string): Finding {
  const found = o.findings.filter((f) => f.rule === rule)
  expect(found).toHaveLength(1)
  return found[0]!
}

afterEach(() => {
  for (const r of roots.splice(0)) rmSync(r, { recursive: true, force: true })
})

describe("checkKeyHygiene", () => {
  it("does not run on win32", () => {
    const o = checkKeyHygiene(ctx(root(), [keyAsset(".nomark/private/a.key", { mode: "0644" })]), "win32")
    expect(o).toEqual({
      check: "key-hygiene",
      ran: false,
      findings: [],
      skipped: "POSIX file modes are not available on win32",
    })
  })

  it("flags group or other bits on private key, ledger and secret-store files, one finding each", () => {
    const o = checkKeyHygiene(
      ctx(root(), [
        keyAsset(".nomark/private/a.key", { mode: "0640" }),
        asset("ledger", ".nomark/private/l.jsonl", { mode: "0604", mtime_ms: NOW.getTime() }),
        asset("secret-store", ".nomark/private/prod.env", { mode: "0644", mtime_ms: NOW.getTime() }),
        keyAsset(".nomark/private/ok.key", { mode: "0600" }),
        asset("secret-store", ".env", { mode: "0644" }),
        keyAsset("src/deep.key", { mode: "0644" }),
      ]),
      "linux"
    )
    const hits = o.findings.filter((f) => f.rule === "key-file-mode")
    expect(hits.map((f) => f.asset_keys[0])).toEqual([
      ".nomark/private/a.key",
      ".nomark/private/l.jsonl",
      ".nomark/private/prod.env",
    ])
    for (const f of hits) {
      expect(f).toMatchObject({ check: "key-hygiene", severity: "high", remediation: "fs-harden", escalation: null })
    }
    expect(only(o, "secret-store-mode").asset_keys).toEqual([".env"])
  })

  it("flags a root secret store with group or other bits, and not a 0600 one or a link", () => {
    const o = checkKeyHygiene(
      ctx(root(), [
        asset("secret-store", ".env.local", { mode: "0666", is_symlink: false }),
        asset("secret-store", ".env", { mode: "0600", is_symlink: false }),
        asset("secret-store", ".env.prod", { mode: "0777", is_symlink: true }),
      ]),
      "linux"
    )
    expect(only(o, "secret-store-mode")).toEqual({
      check: "key-hygiene",
      rule: "secret-store-mode",
      severity: "medium",
      asset_keys: [".env.local"],
      summary: "secret store .env.local has mode 0666 with group or other bits",
      remediation: "fs-harden",
      escalation: null,
    })
  })

  it("flags a loose private directory and not a 0700 one", () => {
    const loose = checkKeyHygiene(ctx(root(), [asset("state-dir", ".nomark/private", { mode: "0755" })]), "linux")
    expect(only(loose, "private-dir-mode")).toMatchObject({
      severity: "high",
      remediation: "fs-harden",
      asset_keys: [".nomark/private"],
    })
    const tight = checkKeyHygiene(ctx(root(), [asset("state-dir", ".nomark/private", { mode: "0700" })]), "linux")
    expect(rules(tight)).not.toContain("private-dir-mode")
  })

  it("flags a symlinked key and not a regular one", () => {
    const o = checkKeyHygiene(
      ctx(root(), [
        keyAsset(".nomark/private/link.key", { is_symlink: true }),
        keyAsset(".nomark/private/file.key"),
      ]),
      "linux"
    )
    expect(only(o, "key-symlink")).toMatchObject({
      severity: "high",
      remediation: null,
      asset_keys: [".nomark/private/link.key"],
      escalation: "a key path is a symbolic link; replace it with a regular file",
    })
  })

  it("flags old keys: the memory key is rotatable, others escalate; a young key passes", () => {
    const old = NOW.getTime() - 91 * DAY
    const o = checkKeyHygiene(
      ctx(root(), [
        keyAsset(MEMORY_KEY, { mtime_ms: old }),
        keyAsset(".nomark/private/tls.pem", { mtime_ms: old }),
        keyAsset(".nomark/private/young.key", { mtime_ms: NOW.getTime() - 89 * DAY }),
      ]),
      "linux"
    )
    const ages = o.findings.filter((f) => f.rule === "key-age")
    expect(ages).toHaveLength(2)
    expect(ages.find((f) => f.asset_keys[0] === MEMORY_KEY)).toMatchObject({
      severity: "medium",
      remediation: "rotate-memory-key",
      escalation: null,
    })
    expect(ages.find((f) => f.asset_keys[0] === ".nomark/private/tls.pem")).toMatchObject({
      severity: "low",
      remediation: null,
      escalation: "no rotation worker exists for this key in this release",
    })
  })

  it("notes git rules were not evaluated outside a work tree but still runs", () => {
    const o = checkKeyHygiene(ctx(root(), [keyAsset(".nomark/private/a.key")]), "linux")
    expect(o.ran).toBe(true)
    expect(o.skipped).toBe("git rules not evaluated: not a git work tree")
    expect(o.findings).toEqual([])
  })

  it("flags a tracked key as critical and an unignored untracked key as medium; an ignored key passes", () => {
    const r = repo()
    put(r, ".nomark/private/tracked.key")
    put(r, ".nomark/private/loose.key")
    put(r, ".nomark/private/ignored.key")
    put(r, ".gitignore", ".nomark/private/ignored.key\n")
    commit(r, ".gitignore", ".nomark/private/tracked.key")
    const o = checkKeyHygiene(
      ctx(r, [
        keyAsset(".nomark/private/tracked.key"),
        keyAsset(".nomark/private/loose.key"),
        keyAsset(".nomark/private/ignored.key"),
      ]),
      "linux"
    )
    expect(o.ran).toBe(true)
    expect(o.skipped).toBeNull()
    expect(only(o, "key-tracked-by-git")).toMatchObject({
      severity: "critical",
      remediation: null,
      asset_keys: [".nomark/private/tracked.key"],
      escalation: "this key is in git history: rotate it and remove it from history; an ignore entry does not help",
    })
    expect(only(o, "key-not-ignored")).toMatchObject({
      severity: "medium",
      remediation: null,
      asset_keys: [".nomark/private/loose.key"],
      escalation: "add an ignore rule for this path; changing a tracked ignore file is the owner's call",
    })
  })

  it("treats a key path as a literal, not a pathspec pattern", () => {
    const r = repo()
    put(r, ".nomark/private/real.key")
    put(r, ".gitignore", "*.key\n")
    commit(r, ".gitignore", ".nomark/private/real.key")
    const o = checkKeyHygiene(ctx(r, [keyAsset(".nomark/private/*.key")]), "linux")
    expect(rules(o)).not.toContain("key-tracked-by-git")
  })
})

function memoryEstate(): string {
  const r = root()
  put(r, "tasks/lessons.md", "lesson one\n")
  put(r, ".nomark/memory/a.md", "memory a\n")
  put(r, ".nomark/memory/b.md", "memory b\n")
  attestMemory(r, { announce: () => undefined })
  return r
}

describe("checkLedgerIntegrity", () => {
  it("passes a ledger made by attestMemory and anchors it", () => {
    const r = memoryEstate()
    const o = checkLedgerIntegrity(ctx(r), {})
    expect(o).toEqual({ check: "ledger-integrity", ran: true, findings: [], skipped: null })
    const anchor = currentMemoryLedgerAnchor(r, NOW)
    expect(anchor).not.toBeNull()
    expect(anchor!.count).toBe(3)
    expect(anchor!.ts).toBe(NOW.toISOString())
    expect(checkLedgerIntegrity(ctx(r, [], anchor), {}).findings).toEqual([])
  })

  it("reports nothing when there is no ledger, and has no anchor", () => {
    const r = root()
    expect(checkLedgerIntegrity(ctx(r), {})).toEqual({ check: "ledger-integrity", ran: true, findings: [], skipped: null })
    expect(currentMemoryLedgerAnchor(r, NOW)).toBeNull()
  })

  it("flags an env override from the injected env, and ignores an empty one", () => {
    const r = memoryEstate()
    const o = checkLedgerIntegrity(ctx(r), { NOMARK_MEMORY_LEDGER: "/elsewhere.jsonl" })
    expect(only(o, "memory-ledger-env-override")).toMatchObject({
      severity: "high",
      remediation: null,
      asset_keys: [LEDGER],
      escalation:
        "NOMARK_MEMORY_KEY or NOMARK_MEMORY_LEDGER is set, so the verifier reads a different key or ledger than the writer; unset it",
    })
    expect(rules(checkLedgerIntegrity(ctx(r), { NOMARK_MEMORY_KEY: "k" }))).toEqual(["memory-ledger-env-override"])
    expect(checkLedgerIntegrity(ctx(r), { NOMARK_MEMORY_KEY: "", NOMARK_MEMORY_LEDGER: "" }).findings).toEqual([])
  })

  it("flags a ledger whose key is missing", () => {
    const r = memoryEstate()
    rmSync(memoryKeyPath(r))
    const o = checkLedgerIntegrity(ctx(r), {})
    expect(only(o, "memory-ledger-key-missing")).toMatchObject({
      severity: "critical",
      remediation: null,
      asset_keys: [LEDGER],
    })
    expect(currentMemoryLedgerAnchor(r, NOW)).toBeNull()
  })

  it("flags a flipped record with its number and no record content", () => {
    const r = memoryEstate()
    const lp = memoryLedgerPath(r)
    const lines = readFileSync(lp, "utf8").trim().split("\n")
    const rec = JSON.parse(lines[1]!) as Record<string, unknown>
    const flipped = "f".repeat(64)
    lines[1] = JSON.stringify({ ...rec, content_hash: flipped })
    writeFileSync(lp, `${lines.join("\n")}\n`)
    const o = checkLedgerIntegrity(ctx(r), {})
    const f = only(o, "memory-ledger-chain")
    expect(f).toMatchObject({
      severity: "critical",
      remediation: null,
      asset_keys: [LEDGER],
      escalation: "full-chain verification fails; re-attesting the ledger is an owner decision",
    })
    expect(f.summary).toContain("record 2")
    expect(f.summary).not.toContain(flipped.slice(0, 12))
    expect(currentMemoryLedgerAnchor(r, NOW)).toBeNull()
  })

  it("flags an unparseable ledger without echoing its content", () => {
    const r = memoryEstate()
    writeFileSync(memoryLedgerPath(r), "not-json-canary\n")
    const f = only(checkLedgerIntegrity(ctx(r), {}), "memory-ledger-chain")
    expect(f.summary).not.toContain("canary")
  })

  it("flags a rollback when a record is cut off the end after an anchor was taken", () => {
    const r = memoryEstate()
    const anchor = currentMemoryLedgerAnchor(r, NOW)
    const lp = memoryLedgerPath(r)
    const lines = readFileSync(lp, "utf8").trim().split("\n")
    writeFileSync(lp, `${lines.slice(0, -1).join("\n")}\n`)
    const o = checkLedgerIntegrity(ctx(r, [], anchor), {})
    expect(rules(o)).toEqual(["memory-ledger-rollback"])
    expect(only(o, "memory-ledger-rollback")).toMatchObject({
      severity: "critical",
      remediation: null,
      asset_keys: [LEDGER],
      escalation: "the ledger is shorter than, or differs from, the one last seen; investigate before trusting memory",
    })
  })

  it("flags a rollback when the anchored head differs", () => {
    const r = memoryEstate()
    const anchor = currentMemoryLedgerAnchor(r, NOW)!
    const o = checkLedgerIntegrity(ctx(r, [], { ...anchor, head: "0".repeat(64) }), {})
    expect(rules(o)).toEqual(["memory-ledger-rollback"])
  })
})

const SECRET_EXPOSURE_ESCALATION =
  "rotate this credential at its issuer and remove it from history; rotating an external credential is an owner action"

function awsShaped(): string {
  return ["AK", "IA", "QZ7X", "K2M9", "P4L8", "W3RT"].join("")
}

describe("checkSecretExposure", () => {
  it("outside a git work tree names the tracked scan as not done and still judges the vaults", () => {
    const vault = asset("secret-store", ".nomark/private/dlp-tokenize/old.json", { mtime_ms: NOW.getTime() - 25 * 3_600_000 })
    const o = checkSecretExposure(ctx(root(), [vault]))
    expect(o.ran).toBe(true)
    expect(o.skipped).toBe("tracked files not scanned: not a git work tree")
    expect(rules(o)).toEqual(["stale-dlp-vault"])
  })

  it("flags a tracked file holding a secret-shaped value without echoing it", () => {
    const r = repo()
    const secret = awsShaped()
    put(r, "config/app.txt", `id ${secret}\n`)
    put(r, "clean.txt", "nothing to see\n")
    put(r, "untracked.txt", `id ${secret}\n`)
    commit(r, "config/app.txt", "clean.txt")
    const o = checkSecretExposure(ctx(r))
    expect(o.ran).toBe(true)
    expect(o.skipped).toBeNull()
    const f = only(o, "secret-in-tracked-file")
    expect(f).toEqual({
      check: "secret-exposure",
      rule: "secret-in-tracked-file",
      severity: "critical",
      asset_keys: ["config/app.txt"],
      summary: "1 secret-shaped value(s) in config/app.txt; detectors: aws_access_key",
      remediation: null,
      escalation: SECRET_EXPOSURE_ESCALATION,
    })
    expect(JSON.stringify(o)).not.toContain(secret)
  })

  it("skips binary files, scans tracked node_modules files, and says an over-size file was not scanned", () => {
    const r = repo()
    const secret = awsShaped()
    put(r, "blob.bin", Buffer.concat([Buffer.from(`id ${secret}\n`), Buffer.from([0, 1, 2])]))
    put(r, "big.txt", `id ${secret}\n${"a".repeat(200)}`)
    put(r, "node_modules/pkg/a.txt", `id ${secret}\n`)
    put(r, "lib/node_modules/pkg/a.txt", `id ${secret}\n`)
    put(r, "small.txt", "fine\n")
    commit(r, "blob.bin", "big.txt", "node_modules/pkg/a.txt", "lib/node_modules/pkg/a.txt", "small.txt")
    const o = checkSecretExposure(ctx(r), { maxFileBytes: 100, maxFiles: 5000, maxTotalBytes: 1 << 20 })
    expect(o.findings.map((f) => f.asset_keys[0]).sort()).toEqual(["lib/node_modules/pkg/a.txt", "node_modules/pkg/a.txt"])
    expect(o.skipped).toBe("partial: 1 tracked file(s) over 100 bytes were not scanned: big.txt")
    expect(o.unjudged).toEqual(["secret-in-tracked-file"])
  })

  it("stops at the file cap with a partial note", () => {
    const r = repo()
    put(r, "a.txt", "one\n")
    put(r, "b.txt", "two\n")
    put(r, "c.txt", `id ${awsShaped()}\n`)
    commit(r, "a.txt", "b.txt", "c.txt")
    const o = checkSecretExposure(ctx(r), { maxFileBytes: 1000, maxFiles: 2, maxTotalBytes: 1 << 20 })
    expect(o.ran).toBe(true)
    expect(o.skipped).toBe("partial: scan caps reached after 2 files")
    expect(o.findings).toEqual([])
  })

  it("stops at the byte cap with a partial note", () => {
    const r = repo()
    put(r, "a.txt", "0123456789\n")
    put(r, "b.txt", "0123456789\n")
    commit(r, "a.txt", "b.txt")
    const o = checkSecretExposure(ctx(r), { maxFileBytes: 1000, maxFiles: 10, maxTotalBytes: 5 })
    expect(o.skipped).toBe("partial: scan caps reached after 1 files")
  })

  it("reports no partial note when the caps are met exactly by the last file", () => {
    const r = repo()
    put(r, "a.txt", "one\n")
    commit(r, "a.txt")
    const o = checkSecretExposure(ctx(r), { maxFileBytes: 1000, maxFiles: 1, maxTotalBytes: 1 << 20 })
    expect(o.skipped).toBeNull()
  })

  it("flags a stale plaintext token vault and not a fresh one", () => {
    const r = repo()
    const o = checkSecretExposure(
      ctx(r, [
        asset("secret-store", ".nomark/private/dlp-tokenize/old.json", { mtime_ms: NOW.getTime() - 25 * 3_600_000 }),
        asset("secret-store", ".nomark/private/dlp-tokenize/new.json", { mtime_ms: NOW.getTime() - 23 * 3_600_000 }),
        asset("secret-store", ".nomark/private/prod.env", { mtime_ms: NOW.getTime() - 100 * DAY }),
      ])
    )
    expect(only(o, "stale-dlp-vault")).toMatchObject({
      check: "secret-exposure",
      severity: "medium",
      remediation: null,
      asset_keys: [".nomark/private/dlp-tokenize/old.json"],
      escalation: "a plaintext token vault outlived its session; delete it once no session is using it",
    })
  })
})

describe("links, a missing ledger and a redirected git", () => {
  it("flags a symlinked key once: as a link, not also as a loose mode", () => {
    const o = checkKeyHygiene(ctx(root(), [keyAsset(MEMORY_KEY, { mode: "0777", is_symlink: true })]), "linux")
    expect(rules(o)).toEqual(["key-symlink"])
  })

  it("flags a symlinked private directory for the owner and offers no mode change through it", () => {
    const o = checkKeyHygiene(ctx(root(), [asset("state-dir", ".nomark/private", { mode: "0777", is_symlink: true })]), "linux")
    expect(rules(o)).toEqual(["private-dir-symlink"])
    expect(only(o, "private-dir-symlink")).toMatchObject({ severity: "high", remediation: null, asset_keys: [".nomark/private"] })
    expect(only(o, "private-dir-symlink").escalation).not.toBeNull()
  })

  it("tells the owner how to rotate a tracked memory key", () => {
    const r = repo()
    put(r, MEMORY_KEY)
    commit(r, MEMORY_KEY)
    const f = only(checkKeyHygiene(ctx(r, [keyAsset(MEMORY_KEY)]), "linux"), "key-tracked-by-git")
    expect(f.escalation).toContain("defend rotate memory-key --exposure")
  })

  it("still sees a tracked key when GIT_DIR in the environment points elsewhere", () => {
    const r = repo()
    put(r, ".nomark/private/a.key")
    commit(r, ".nomark/private/a.key")
    const before = process.env["GIT_DIR"]
    process.env["GIT_DIR"] = join(r, "not-a-repo")
    try {
      expect(rules(checkKeyHygiene(ctx(r, [keyAsset(".nomark/private/a.key")]), "linux"))).toContain("key-tracked-by-git")
    } finally {
      if (before === undefined) delete process.env["GIT_DIR"]
      else process.env["GIT_DIR"] = before
    }
  })

  it("flags a rollback when the ledger is gone after an anchor was taken", () => {
    const r = memoryEstate()
    const anchor = currentMemoryLedgerAnchor(r, NOW)
    rmSync(memoryLedgerPath(r))
    const o = checkLedgerIntegrity(ctx(r, [], anchor), {})
    expect(rules(o)).toEqual(["memory-ledger-rollback"])
    expect(only(o, "memory-ledger-rollback").severity).toBe("critical")
  })

  it("gives the owner a next step when the ledger's key is missing", () => {
    const r = memoryEstate()
    rmSync(memoryKeyPath(r))
    expect(only(checkLedgerIntegrity(ctx(r), {}), "memory-ledger-key-missing").escalation).not.toBeNull()
  })
})

describe("an interrupted key rotation", () => {
  it("is reported to the owner, who is told how to resume it and when not to", () => {
    const r = memoryEstate()
    put(r, ".nomark/private/rotation.json", "{}")
    const f = only(checkLedgerIntegrity(ctx(r), {}), "memory-key-rotation-interrupted")
    expect(f).toMatchObject({ severity: "high", remediation: null, asset_keys: [LEDGER] })
    expect(f.escalation).toContain("defend rotate memory-key --resume")
    expect(f.escalation).toContain("if you did not start one")
  })

  it("is reported even when the rotation left no ledger behind", () => {
    const r = root()
    put(r, ".nomark/private/rotation.json", "{}")
    expect(rules(checkLedgerIntegrity(ctx(r), {}))).toEqual(["memory-key-rotation-interrupted"])
  })
})
