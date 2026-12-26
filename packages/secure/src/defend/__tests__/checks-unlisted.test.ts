// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// A directory the inventory could not list or look into is never read as "nothing there".
// The tests run as any user, so a refused listing is simulated rather than made with chmod.
import { execFileSync } from "node:child_process"
import * as fs from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { afterEach, describe, expect, it, vi } from "vitest"

const blocked = { readdir: new Set<string>(), lstat: new Set<string>() }

function refused(): Error {
  return Object.assign(new Error("EACCES: permission denied"), { code: "EACCES" })
}

vi.mock("node:fs", async (importOriginal) => {
  const real = await importOriginal<typeof import("node:fs")>()
  const hit = (set: Set<string>, p: fs.PathLike): boolean => [...set].some((end) => String(p).endsWith(end))
  const readdirSync = ((p: fs.PathLike, ...rest: unknown[]): unknown => {
    if (hit(blocked.readdir, p)) throw refused()
    return (real.readdirSync as (...a: unknown[]) => unknown)(p, ...rest)
  }) as typeof real.readdirSync
  const lstatSync = ((p: fs.PathLike, ...rest: unknown[]): unknown => {
    if (hit(blocked.lstat, p)) throw refused()
    return (real.lstatSync as (...a: unknown[]) => unknown)(p, ...rest)
  }) as typeof real.lstatSync
  return { ...real, default: { ...real, readdirSync, lstatSync }, readdirSync, lstatSync }
})

const { discoverEstate } = await import("../discover.js")
const { checkKeyHygiene } = await import("../checks/key-hygiene.js")
const { checkSecretExposure } = await import("../checks/secret-exposure.js")
const { emptyState } = await import("../graph.js")
const { runDefender } = await import("../engine.js")
type Asset = import("../types.js").Asset
type CheckContext = import("../types.js").CheckContext

const NOW = new Date("2026-12-01T00:00:00.000Z")
const roots: string[] = []

afterEach(() => {
  blocked.readdir.clear()
  blocked.lstat.clear()
  for (const r of roots.splice(0)) fs.rmSync(r, { recursive: true, force: true })
})

function root(): string {
  const dir = fs.mkdtempSync(join(tmpdir(), "nomark-defend-"))
  roots.push(dir)
  return dir
}

function put(base: string, rel: string, mode = 0o600): void {
  fs.mkdirSync(dirname(join(base, rel)), { recursive: true, mode: 0o700 })
  fs.writeFileSync(join(base, rel), "x")
  fs.chmodSync(join(base, rel), mode)
}

function git(base: string, ...args: string[]): void {
  execFileSync("git", ["-c", "commit.gpgsign=false", "-c", "user.email=defend@test.invalid", "-c", "user.name=defend", ...args], {
    cwd: base,
    stdio: "ignore",
  })
}

function inventory(r: string): readonly Asset[] {
  const ts = NOW.toISOString()
  return discoverEstate(r).map((a) => ({ ...a, id: `${a.kind}:${a.key}`, first_seen: ts, last_seen: ts }))
}

function ctx(r: string, assets: readonly Asset[]): CheckContext {
  return { root: r, now: NOW, maxKeyAgeDays: 90, advisoriesPath: null, state: { ...emptyState(), assets } }
}

function listed(r: string): readonly string[] {
  return discoverEstate(r).map((a) => `${a.kind}:${a.key}:${String(a.attrs["unlisted"] ?? false)}`)
}

describe("discoverEstate: a directory it could not list", () => {
  it("marks the private directory unlisted instead of reporting no keys", () => {
    const r = root()
    put(r, ".nomark/private/k.key")
    blocked.readdir.add("/.nomark/private")
    expect(listed(r)).toEqual(["state-dir:.nomark/private:true"])
  })

  it("marks the private directory unlisted when an entry in it could not be examined", () => {
    const r = root()
    put(r, ".nomark/private/k.key")
    blocked.lstat.add("/.nomark/private/k.key")
    expect(listed(r)).toEqual(["state-dir:.nomark/private:true"])
  })

  it("marks .nomark unlisted when the private directory in it could not be examined", () => {
    const r = root()
    put(r, ".nomark/private/k.key")
    blocked.lstat.add("/.nomark/private")
    expect(listed(r)).toEqual(["state-dir:.nomark:true"])
  })

  it("lists the token-vault directory it could not list", () => {
    const r = root()
    put(r, ".nomark/private/dlp-tokenize/v.json")
    blocked.readdir.add("/dlp-tokenize")
    expect(listed(r)).toEqual(["state-dir:.nomark/private:false", "state-dir:.nomark/private/dlp-tokenize:true"])
  })

  it("lists the estate root as unlisted when it could not list it", () => {
    const r = root()
    put(r, ".env", 0o644)
    blocked.readdir.add(r)
    expect(listed(r)).toEqual(["state-dir:.:true"])
  })

  it("lists the estate root as unlisted when .nomark in it could not be examined", () => {
    const r = root()
    put(r, ".nomark/private/k.key")
    blocked.lstat.add("/.nomark")
    expect(listed(r)).toEqual(["state-dir:.:true"])
  })
})

describe("the checks over a directory that could not be listed", () => {
  it("key-hygiene leaves the key rules unjudged and names the directory", () => {
    const r = root()
    put(r, ".nomark/private/k.key")
    blocked.readdir.add("/.nomark/private")
    const o = checkKeyHygiene(ctx(r, inventory(r)), "linux")
    expect(o.skipped).toContain(".nomark/private")
    expect(o.unjudged).toEqual(expect.arrayContaining(["key-file-mode", "key-age", "key-tracked-by-git", "key-not-ignored"]))
    expect(o.unjudged).not.toContain("private-dir-mode")
  })

  it("key-hygiene leaves secret-store-mode unjudged when the root could not be listed", () => {
    const r = root()
    blocked.readdir.add(r)
    const o = checkKeyHygiene(ctx(r, inventory(r)), "linux")
    expect(o.unjudged).toContain("secret-store-mode")
  })

  it("an estate root that could not be examined in full hides every key rule and the vault rule", () => {
    const r = root()
    put(r, ".nomark/private/k.key", 0o644)
    blocked.lstat.add("/.nomark")
    const assets = inventory(r)
    const keys = checkKeyHygiene(ctx(r, assets), "linux")
    expect(keys.unjudged).toEqual(
      expect.arrayContaining(["secret-store-mode", "private-dir-mode", "key-file-mode", "key-age", "key-tracked-by-git", "key-not-ignored"])
    )
    expect(keys.skipped).toContain("partial: . could not be listed in full")
    expect(checkSecretExposure(ctx(r, assets)).unjudged).toContain("stale-dlp-vault")
  })

  it("secret-exposure leaves stale-dlp-vault unjudged when the vault directory could not be listed", () => {
    const r = root()
    put(r, ".nomark/private/dlp-tokenize/v.json")
    blocked.readdir.add("/dlp-tokenize")
    const o = checkSecretExposure(ctx(r, inventory(r)))
    expect(o.unjudged).toContain("stale-dlp-vault")
    expect(o.skipped).toContain(".nomark/private/dlp-tokenize")
  })

  it("does not close a tracked-key weakness, and the run is not goals_met", () => {
    const r = root()
    git(r, "init", "-q")
    put(r, ".nomark/private/k.key")
    fs.chmodSync(join(r, ".nomark"), 0o700)
    git(r, "add", "-f", "--", ".nomark/private/k.key")
    git(r, "commit", "-q", "-m", "t")
    const first = runDefender({ root: r, apply: false, platform: "linux", env: {} })
    expect(first.weaknesses.find((w) => w.rule === "key-tracked-by-git")?.state).toBe("escalated")

    blocked.readdir.add("/.nomark/private")
    const second = runDefender({ root: r, apply: false, platform: "linux", env: {} })
    expect(second.terminal).not.toBe("goals_met")
    expect(second.weaknesses.find((w) => w.rule === "key-tracked-by-git")?.state).toBe("escalated")
    expect(second.skipped.find((s) => s.check === "key-hygiene")?.reason).toContain(".nomark/private")
  })
})
