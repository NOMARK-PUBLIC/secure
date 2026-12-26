// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { chmodSync, linkSync, mkdirSync, mkdtempSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs"
import { tmpdir as systemTmpdir } from "node:os"
import { realpathSync } from "node:fs"
const tmpdir = (): string => realpathSync(systemTmpdir())
import { join } from "node:path"
import { afterEach, describe, expect, it } from "vitest"
import { DIR_MODE, FILE_MODE, hardenPaths } from "../remediate/fs-harden.js"
import { ScopeError, isInside, resolveInside } from "../scope.js"

const roots: string[] = []

function root(): string {
  const dir = mkdtempSync(join(tmpdir(), "nomark-defend-"))
  roots.push(dir)
  return dir
}

function file(dir: string, rel: string, mode: number): string {
  const p = join(dir, rel)
  writeFileSync(p, "x")
  chmodSync(p, mode)
  return p
}

function dir(base: string, rel: string, mode: number): string {
  const p = join(base, rel)
  mkdirSync(p)
  chmodSync(p, mode)
  return p
}

function mode(p: string): number {
  return statSync(p).mode & 0o7777
}

afterEach(() => {
  for (const r of roots.splice(0)) rmSync(r, { recursive: true, force: true })
})

describe("hardenPaths", () => {
  it("exports the ceilings", () => {
    expect(FILE_MODE).toBe(0o600)
    expect(DIR_MODE).toBe(0o700)
  })

  it("tightens a 0644 file to 0600 and counts one change", () => {
    const r = root()
    const p = file(r, "key.pem", 0o644)
    const res = hardenPaths(r, [{ path: "key.pem", kind: "file" }], "linux")
    expect(res).toEqual({ ok: true, changed: 1, detail: "1 of 1 paths tightened" })
    expect(mode(p)).toBe(0o600)
  })

  it("tightens a 0755 directory to 0700", () => {
    const r = root()
    const p = dir(r, "private", 0o755)
    const res = hardenPaths(r, [{ path: "private", kind: "dir" }], "linux")
    expect(res.ok).toBe(true)
    expect(res.changed).toBe(1)
    expect(mode(p)).toBe(0o700)
  })

  it("leaves an already-0600 file untouched", () => {
    const r = root()
    const p = file(r, "k", 0o600)
    const res = hardenPaths(r, [{ path: "k", kind: "file" }], "linux")
    expect(res).toEqual({ ok: true, changed: 0, detail: "0 of 1 paths tightened" })
    expect(mode(p)).toBe(0o600)
  })

  it("never loosens: a 0400 file stays 0400", () => {
    const r = root()
    const p = file(r, "k", 0o400)
    const res = hardenPaths(r, [{ path: "k", kind: "file" }], "linux")
    expect(res).toEqual({ ok: true, changed: 0, detail: "0 of 1 paths tightened" })
    expect(mode(p)).toBe(0o400)
  })

  it("clears special bits above the ceiling", () => {
    const r = root()
    const p = file(r, "k", 0o4600)
    const res = hardenPaths(r, [{ path: "k", kind: "file" }], "linux")
    expect(res.changed).toBe(1)
    expect(mode(p)).toBe(0o600)
  })

  it("refuses a target that is a symbolic link and leaves its target's mode alone", () => {
    const r = root()
    const real = file(r, "real", 0o644)
    symlinkSync(real, join(r, "link"))
    const res = hardenPaths(r, [{ path: "link", kind: "file" }], "linux")
    expect(res).toEqual({ ok: false, changed: 0, detail: "0 of 1 paths tightened; 1 refused (symbolic link)" })
    expect(mode(real)).toBe(0o644)
  })

  it("refuses a path through a symlinked parent directory", () => {
    const r = root()
    const realDir = dir(r, "real", 0o755)
    const inner = file(realDir, "k", 0o644)
    symlinkSync(realDir, join(r, "via"))
    const res = hardenPaths(r, [{ path: "via/k", kind: "file" }], "linux")
    expect(res.ok).toBe(false)
    expect(res.changed).toBe(0)
    expect(mode(inner)).toBe(0o644)
  })

  it("refuses an escape, an absolute path and a NUL byte without changing anything", () => {
    const outer = root()
    const r = join(outer, "estate")
    mkdirSync(r)
    const outside = file(outer, "outside", 0o644)
    for (const path of ["../outside", outside, "out\0side"]) {
      const res = hardenPaths(r, [{ path, kind: "file" }], "linux")
      expect(res.ok).toBe(false)
      expect(res.changed).toBe(0)
      expect(res.detail).not.toContain("outside")
    }
    expect(mode(outside)).toBe(0o644)
  })

  it("refuses kind file pointed at a directory", () => {
    const r = root()
    const p = dir(r, "d", 0o755)
    const res = hardenPaths(r, [{ path: "d", kind: "file" }], "linux")
    expect(res.ok).toBe(false)
    expect(res.changed).toBe(0)
    expect(res.detail).toBe("0 of 1 paths tightened; 1 refused (wrong kind)")
    expect(mode(p)).toBe(0o755)
  })

  it("refuses kind dir pointed at a file", () => {
    const r = root()
    const p = file(r, "f", 0o644)
    const res = hardenPaths(r, [{ path: "f", kind: "dir" }], "linux")
    expect(res.ok).toBe(false)
    expect(mode(p)).toBe(0o644)
  })

  it("keeps going after a failed target and reports each count", () => {
    const r = root()
    const a = file(r, "a", 0o644)
    const b = file(r, "b", 0o640)
    symlinkSync(a, join(r, "l"))
    const res = hardenPaths(
      r,
      [
        { path: "a", kind: "file" },
        { path: "l", kind: "file" },
        { path: "b", kind: "file" },
      ],
      "linux",
    )
    expect(res).toEqual({ ok: false, changed: 2, detail: "2 of 3 paths tightened; 1 refused (symbolic link)" })
    expect(mode(a)).toBe(0o600)
    expect(mode(b)).toBe(0o600)
  })

  it("refuses a missing target", () => {
    const r = root()
    const res = hardenPaths(r, [{ path: "nope", kind: "file" }], "linux")
    expect(res).toEqual({ ok: false, changed: 0, detail: "0 of 1 paths tightened; 1 refused (missing)" })
  })

  it("refuses a file with a second hard link and leaves the shared mode alone", () => {
    const r = root()
    const victim = file(root(), "victim", 0o644)
    linkSync(victim, join(r, "k.key"))
    const res = hardenPaths(r, [{ path: "k.key", kind: "file" }], "linux")
    expect(res).toEqual({ ok: false, changed: 0, detail: "0 of 1 paths tightened; 1 refused (hard link)" })
    expect(mode(victim)).toBe(0o644)
  })

  it("skips on win32 and touches nothing", () => {
    const r = root()
    const p = file(r, "k", 0o644)
    const res = hardenPaths(r, [{ path: "k", kind: "file" }], "win32")
    expect(res).toEqual({ ok: false, changed: 0, detail: "skipped: POSIX file modes are not available on win32" })
    expect(mode(p)).toBe(0o644)
  })

  it("works when the estate root itself is reached through a link", () => {
    const outer = root()
    const real = dir(outer, "estate", 0o755)
    const p = file(real, "k", 0o644)
    const linked = join(outer, "linked")
    symlinkSync(real, linked)
    const res = hardenPaths(linked, [{ path: "k", kind: "file" }], "linux")
    expect(res.ok).toBe(true)
    expect(mode(p)).toBe(0o600)
  })
})

describe("resolveInside", () => {
  it("rejects malformed paths", () => {
    const r = root()
    mkdirSync(join(r, "a"))
    for (const rel of ["", "/a", "a\0", "a\\b", "..", "a/..", "./a", "a/.", "a//b"]) {
      expect(() => resolveInside(r, rel, { mustExist: false })).toThrow(ScopeError)
    }
  })

  it("throws for a missing component by default", () => {
    const r = root()
    expect(() => resolveInside(r, "missing/leaf")).toThrow(ScopeError)
  })

  it("with mustExist false accepts a new leaf but still refuses a symlinked parent", () => {
    const r = root()
    const real = dir(r, "real", 0o700)
    symlinkSync(real, join(r, "via"))
    expect(resolveInside(r, "real/new.json", { mustExist: false })).toBe(join(real, "new.json"))
    expect(resolveInside(r, "real/new/deeper", { mustExist: false })).toBe(join(real, "new", "deeper"))
    expect(() => resolveInside(r, "via/new.json", { mustExist: false })).toThrow(ScopeError)
  })
})

describe("isInside", () => {
  it("accepts the root and paths under it, including not-yet-existing ones", () => {
    const r = root()
    mkdirSync(join(r, "a"))
    expect(isInside(r, r)).toBe(true)
    expect(isInside(r, join(r, "a"))).toBe(true)
    expect(isInside(r, join(r, "a", "new", "leaf"))).toBe(true)
  })

  it("rejects paths outside, by traversal or through a link", () => {
    const outer = root()
    const r = join(outer, "estate")
    mkdirSync(r)
    const elsewhere = join(outer, "elsewhere")
    mkdirSync(elsewhere)
    symlinkSync(elsewhere, join(r, "out"))
    expect(isInside(r, outer)).toBe(false)
    expect(isInside(r, join(r, "..", "elsewhere"))).toBe(false)
    expect(isInside(r, join(outer, "estate-sibling"))).toBe(false)
    expect(isInside(r, join(r, "out", "x"))).toBe(false)
  })
})
