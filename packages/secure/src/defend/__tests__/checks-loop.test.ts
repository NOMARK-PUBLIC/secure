// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// What the checks judge decides what the loop closes: a weakness closes only where a check looked.
import { execFileSync } from "node:child_process"
import { randomBytes } from "node:crypto"
import { chmodSync, mkdirSync, mkdtempSync, renameSync, rmSync, statSync, symlinkSync, utimesSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { afterEach, describe, expect, it } from "vitest"
import { runDefender } from "../engine.js"
import type { RunReport } from "../types.js"

const roots: string[] = []

afterEach(() => {
  for (const r of roots.splice(0)) rmSync(r, { recursive: true, force: true })
})

function git(base: string, ...args: string[]): void {
  execFileSync("git", ["-c", "commit.gpgsign=false", "-c", "user.email=defend@test.invalid", "-c", "user.name=defend", ...args], {
    cwd: base,
    stdio: "ignore",
  })
}

function put(base: string, rel: string, body: string, mode = 0o600): string {
  const p = join(base, rel)
  mkdirSync(dirname(p), { recursive: true, mode: 0o700 })
  writeFileSync(p, body)
  chmodSync(p, mode)
  return p
}

/** A git estate inside its own scratch directory, with an ignore file committed and a 0700 private directory. */
function estate(ignore: string): { readonly outer: string; readonly root: string } {
  const outer = mkdtempSync(join(tmpdir(), "nomark-defend-"))
  roots.push(outer)
  const root = join(outer, "estate")
  mkdirSync(root)
  git(root, "init", "-q")
  put(root, ".gitignore", ignore, 0o644)
  git(root, "add", "--", ".gitignore")
  git(root, "commit", "-q", "-m", "t")
  mkdirSync(join(root, ".nomark/private"), { recursive: true, mode: 0o700 })
  chmodSync(join(root, ".nomark/private"), 0o700)
  return { outer, root }
}

function run(root: string, apply = false): RunReport {
  return runDefender({ root, apply, platform: "linux", env: {} })
}

function stateOf(report: RunReport, rule: string): string | undefined {
  return report.weaknesses.find((w) => w.rule === rule)?.state
}

function fakeToken(): string {
  const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
  return "ghp_" + [...randomBytes(36)].map((b) => alnum[b % alnum.length]).join("")
}

describe("a linked leaf does not keep other weaknesses open", () => {
  it("a key-file-mode weakness fixed by hand closes while an unrelated root .env is a link", () => {
    const { outer, root } = estate(".nomark/private/\n.env\n")
    put(outer, "shared/env", "X=1\n")
    symlinkSync("../shared/env", join(root, ".env"))
    const key = put(root, ".nomark/private/k.key", "placeholder\n", 0o644)
    expect(stateOf(run(root), "key-file-mode")).toBe("open")
    chmodSync(key, 0o600)
    expect(stateOf(run(root), "key-file-mode")).toBe("verified")
  })

  it("a key-file-mode weakness hardened by the worker is verified on the next run while a root .env is a link", () => {
    const { outer, root } = estate(".nomark/private/\n.env\n")
    writeFileSync(join(outer, "shared.env"), "A=b\n")
    symlinkSync("../shared.env", join(root, ".env"))
    const key = put(root, ".nomark/private/memory-integrity.key", "k", 0o644)
    run(root, true)
    expect(statSync(key).mode & 0o777).toBe(0o600)
    expect(stateOf(run(root, true), "key-file-mode")).toBe("verified")
  })
})

describe("a file replaced by a link does not close what was open on it", () => {
  it("a loose root .env moved aside and linked back does not close secret-store-mode: it goes to the owner, and the run is not goals_met", () => {
    const { outer, root } = estate(".env\n.nomark/\n")
    put(root, ".env", "TOKEN=x\n", 0o644)
    expect(stateOf(run(root), "secret-store-mode")).toBe("open")
    renameSync(join(root, ".env"), join(outer, "shared.env"))
    symlinkSync("../shared.env", join(root, ".env"))
    const second = run(root)
    // No check reported it in this run, so the planner sends the stored weakness to the owner instead of acting on it.
    expect({ terminal: second.terminal, state: stateOf(second, "secret-store-mode") }).toEqual({ terminal: "quiescent", state: "escalated" })
    expect(second.skipped.find((s) => s.check === "key-hygiene")?.reason).toContain("not assessed through a symbolic link: .env")
  })

  it("an old key moved aside and linked back keeps key-age open: the link's own fresh time is not the key's", () => {
    const { outer, root } = estate(".nomark/private/\n")
    const key = put(root, ".nomark/private/k.key", "placeholder\n")
    const old = new Date(Date.now() - 400 * 86_400_000)
    utimesSync(key, old, old)
    expect(stateOf(run(root), "key-age")).toBe("escalated")
    renameSync(key, join(outer, "k.key"))
    symlinkSync(join(outer, "k.key"), key)
    const second = run(root)
    expect(stateOf(second, "key-age")).toBe("escalated")
    expect(stateOf(second, "key-symlink")).toBe("escalated")
  })
})

describe("a linked token-vault directory", () => {
  it("does not close the stale-dlp-vault weakness as verified", () => {
    const { outer, root } = estate(".nomark/private/\n")
    const dlp = join(root, ".nomark/private/dlp-tokenize")
    const vault = put(root, ".nomark/private/dlp-tokenize/v.json", "{}\n")
    const old = new Date(Date.now() - 3 * 86_400_000)
    utimesSync(vault, old, old)
    expect(stateOf(run(root), "stale-dlp-vault")).toBe("escalated")
    renameSync(dlp, join(outer, "dlp-real"))
    symlinkSync("../../../dlp-real", dlp)
    const second = run(root)
    expect(stateOf(second, "stale-dlp-vault")).toBe("escalated")
    expect(second.skipped.find((s) => s.check === "secret-exposure")?.reason).toContain(".nomark/private/dlp-tokenize")
  })
})

describe("a tracked file removed from the working tree only", () => {
  it("does not close secret-in-tracked-file while git still tracks it", () => {
    const { root } = estate(".nomark/private/\n")
    put(root, "src/creds.txt", `token=${fakeToken()}\n`, 0o644)
    git(root, "add", "--", "src/creds.txt")
    git(root, "commit", "-q", "-m", "t")
    expect(stateOf(run(root), "secret-in-tracked-file")).toBe("escalated")
    rmSync(join(root, "src/creds.txt"))
    const second = run(root)
    expect(second.terminal).not.toBe("goals_met")
    expect(stateOf(second, "secret-in-tracked-file")).toBe("escalated")
    expect(second.skipped.find((s) => s.check === "secret-exposure")?.reason).toContain("src/creds.txt")
  })
})

describe("a root secret store with group or other bits", () => {
  it("is reported and hardened under --apply, and the weakness closes", () => {
    const { root } = estate(".env\n.nomark/\n")
    const env = put(root, ".env", "TOKEN=x\n", 0o666)
    const first = run(root, true)
    expect(first.weaknesses.find((w) => w.rule === "secret-store-mode")?.summary).toBe("secret store .env has mode 0666 with group or other bits")
    expect(statSync(env).mode & 0o777).toBe(0o600)
    expect(stateOf(run(root, true), "secret-store-mode")).toBe("verified")
  })
})
