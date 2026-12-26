// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"
import { afterEach, describe, expect, it } from "vitest"
import { discoverEstate } from "../discover.js"

const roots: string[] = []

function root(): string {
  const dir = mkdtempSync(join(tmpdir(), "nomark-defend-"))
  roots.push(dir)
  return dir
}

function put(base: string, rel: string, mode: number, body = "x"): void {
  const p = join(base, rel)
  mkdirSync(dirname(p), { recursive: true })
  writeFileSync(p, body)
  chmodSync(p, mode)
}

function estate(): string {
  const r = root()
  mkdirSync(join(r, ".nomark/private"), { recursive: true })
  chmodSync(join(r, ".nomark/private"), 0o700)
  put(r, ".nomark/private/memory.key", 0o600)
  put(r, ".nomark/private/tls.pem", 0o644)
  put(r, ".nomark/private/service-key.json", 0o640)
  put(r, ".nomark/private/memory.jsonl", 0o600)
  put(r, ".nomark/private/prod.env", 0o600)
  put(r, ".nomark/private/rotation.json", 0o600)
  put(r, ".nomark/private/.rotation-new.key", 0o600)
  put(r, ".nomark/private/notes.txt", 0o644)
  put(r, ".nomark/private/dlp-tokenize/vault.json", 0o600)
  put(r, ".nomark/private/dlp-tokenize/readme.md", 0o644)
  put(r, ".nomark/private/defend/state.json", 0o600)
  put(r, ".nomark/private/defend/ledger.jsonl", 0o600)
  put(r, ".nomark/private/retired/old.key", 0o600)
  put(r, ".nomark/private/retired/old.jsonl", 0o600)
  put(r, ".env", 0o644)
  put(r, ".env.local", 0o600)
  put(r, ".env.example", 0o644)
  put(r, ".env.sample", 0o644)
  put(r, ".env.template", 0o644)
  put(r, "package.json", 0o644)
  put(r, "pnpm-lock.yaml", 0o644)
  put(r, "package-lock.json", 0o644)
  put(r, "pnpm-workspace.yaml", 0o644)
  put(r, "README.md", 0o644)
  put(r, "src/deep.key", 0o600)
  return r
}

afterEach(() => {
  for (const r of roots.splice(0)) rmSync(r, { recursive: true, force: true })
})

describe("discoverEstate", () => {
  it("inventories every listed kind with the right keys and mode strings", () => {
    const got = discoverEstate(estate()).map((a) => [a.kind, a.key, a.attrs.mode])
    expect(got).toEqual([
      ["key", ".nomark/private/memory.key", "0600"],
      ["key", ".nomark/private/service-key.json", "0640"],
      ["key", ".nomark/private/tls.pem", "0644"],
      ["ledger", ".nomark/private/memory.jsonl", "0600"],
      ["manifest", "package-lock.json", "0644"],
      ["manifest", "package.json", "0644"],
      ["manifest", "pnpm-lock.yaml", "0644"],
      ["manifest", "pnpm-workspace.yaml", "0644"],
      ["secret-store", ".env", "0644"],
      ["secret-store", ".env.local", "0600"],
      ["secret-store", ".nomark/private/dlp-tokenize/vault.json", "0600"],
      ["secret-store", ".nomark/private/prod.env", "0600"],
      ["state-dir", ".nomark/private", "0700"],
    ])
  })

  it("reports size, an integer mtime and is_symlink false for plain files", () => {
    const r = root()
    put(r, "package.json", 0o644, "12345")
    const [asset] = discoverEstate(r)
    expect(asset?.attrs.size).toBe(5)
    expect(Number.isInteger(asset?.attrs.mtime_ms)).toBe(true)
    expect(asset?.attrs.is_symlink).toBe(false)
  })

  it("excludes example env files and the rotation journal", () => {
    const keys = discoverEstate(estate()).map((a) => a.key)
    for (const k of [".env.example", ".env.sample", ".env.template", ".nomark/private/rotation.json", ".nomark/private/.rotation-new.key"]) {
      expect(keys).not.toContain(k)
    }
  })

  it("reports nothing under defend or retired, and does not walk the repository", () => {
    const keys = discoverEstate(estate()).map((a) => a.key)
    expect(keys.filter((k) => k.startsWith(".nomark/private/defend") || k.startsWith(".nomark/private/retired"))).toEqual([])
    expect(keys).not.toContain("src/deep.key")
  })

  it("reports a link named like a key as a link, without statting through it", () => {
    const r = root()
    const outside = root()
    const target = join(outside, "real-target-file-with-a-long-name")
    writeFileSync(target, "x".repeat(4096))
    chmodSync(target, 0o600)
    mkdirSync(join(r, ".nomark/private"), { recursive: true })
    symlinkSync(target, join(r, ".nomark/private/stolen.key"))
    const link = discoverEstate(r).find((a) => a.key === ".nomark/private/stolen.key")
    expect(link?.kind).toBe("key")
    expect(link?.attrs.is_symlink).toBe(true)
    expect(link?.attrs.mode).not.toBe("0600")
    expect(link?.attrs.size).toBe(target.length)
  })

  it("does not descend through a linked state directory", () => {
    const r = root()
    const outside = root()
    put(outside, "real.key", 0o600)
    mkdirSync(join(r, ".nomark"))
    symlinkSync(outside, join(r, ".nomark/private"))
    const got = discoverEstate(r)
    expect(got.map((a) => [a.kind, a.key, a.attrs.is_symlink])).toEqual([["state-dir", ".nomark/private", true]])
  })

  it("gives only root-level assets when there is no .nomark", () => {
    const r = root()
    put(r, ".env", 0o600)
    put(r, "package.json", 0o644)
    expect(discoverEstate(r).map((a) => [a.kind, a.key])).toEqual([
      ["manifest", "package.json"],
      ["secret-store", ".env"],
    ])
  })

  it("returns nothing for a missing root", () => {
    expect(discoverEstate(join(root(), "absent"))).toEqual([])
  })

  it("is deterministic", () => {
    const r = estate()
    expect(discoverEstate(r)).toEqual(discoverEstate(r))
  })

  it("never reads file content", () => {
    const src = readFileSync(fileURLToPath(new URL("../discover.ts", import.meta.url)), "utf8")
    expect(src).not.toContain("readFileSync")
    expect(src).not.toContain("openSync")
  })
})
