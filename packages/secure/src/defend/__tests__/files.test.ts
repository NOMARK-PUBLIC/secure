// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { execFileSync } from "node:child_process"
import { existsSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { afterEach, describe, expect, it } from "vitest"
import { DefendFileError, appendOwn, checkDefendDir, ensureDefendDir, readBounded, readOwn, writeOwn } from "../files.js"
import { buildPatchPlan, writePatchPlan } from "../remediate/patch-plan.js"
import { DEFEND_DIR, PATCH_PLAN_FILENAME } from "../types.js"

const roots: string[] = []

afterEach(() => {
  for (const r of roots.splice(0)) rmSync(r, { recursive: true, force: true })
})

function tmp(): string {
  const dir = mkdtempSync(join(tmpdir(), "nomark-defend-"))
  roots.push(dir)
  return dir
}

describe("readBounded", () => {
  it("returns the bytes of a regular file", () => {
    const p = join(tmp(), "a")
    writeFileSync(p, "hello")
    expect(readBounded(p, 100)).toEqual({ data: Buffer.from("hello") })
  })

  it("says absent for a missing file and for a path under a file", () => {
    const dir = tmp()
    writeFileSync(join(dir, "a"), "x")
    expect(readBounded(join(dir, "nope"), 100)).toEqual({ refused: "absent" })
    expect(readBounded(join(dir, "a", "b"), 100)).toEqual({ refused: "absent" })
  })

  it("refuses a link, even a dangling one, unless told the operator named the path", () => {
    const dir = tmp()
    writeFileSync(join(dir, "real"), "secret")
    symlinkSync(join(dir, "real"), join(dir, "link"))
    symlinkSync(join(dir, "gone"), join(dir, "dangling"))
    expect(readBounded(join(dir, "link"), 100)).toEqual({ refused: "link" })
    expect(readBounded(join(dir, "dangling"), 100)).toEqual({ refused: "link" })
    expect(readBounded(join(dir, "link"), 100, true)).toEqual({ data: Buffer.from("secret") })
  })

  it("refuses a FIFO without waiting for a writer", () => {
    const fifo = join(tmp(), "fifo")
    execFileSync("mkfifo", [fifo])
    expect(readBounded(fifo, 100)).toEqual({ refused: "special" })
  })

  it("refuses an endless device reached through a followed link instead of reading it", () => {
    const link = join(tmp(), "zero")
    symlinkSync("/dev/zero", link)
    expect(readBounded(link, 100, true)).toEqual({ refused: "special" })
  })

  it("refuses a directory and a file over the limit", () => {
    const dir = tmp()
    writeFileSync(join(dir, "big"), "x".repeat(101))
    expect(readBounded(dir, 100)).toEqual({ refused: "special" })
    expect(readBounded(join(dir, "big"), 100)).toEqual({ refused: "large" })
  })
})

describe("readOwn", () => {
  it("is null for a file that does not exist yet and the text for one that does", () => {
    const dir = tmp()
    expect(readOwn(join(dir, "state.json"), 100, "the state file")).toBeNull()
    writeFileSync(join(dir, "state.json"), "{}")
    expect(readOwn(join(dir, "state.json"), 100, "the state file")).toBe("{}")
  })

  it("throws a message that names the defender's file and nothing read from it", () => {
    const dir = tmp()
    symlinkSync("/etc/hostname", join(dir, "state.json"))
    expect(() => readOwn(join(dir, "state.json"), 100, "the state file")).toThrow(
      new DefendFileError("the state file is a symbolic link; the defender will not use it")
    )
  })

  it("keeps the code of a file it could not open, in the error and in the message", () => {
    const path = join(tmp(), "x".repeat(300))
    expect(readBounded(path, 100)).toEqual({ refused: "unreadable", code: "ENAMETOOLONG" })
    let err: unknown
    try {
      readOwn(path, 100, "the state file")
    } catch (e) {
      err = e
    }
    expect(err).toBeInstanceOf(DefendFileError)
    expect(err).toMatchObject({ code: "ENAMETOOLONG", message: "the state file cannot be read (ENAMETOOLONG); the defender will not use it" })
  })
})

describe("ensureDefendDir", () => {
  it("creates the missing directories 0700 and returns the defender directory", () => {
    const root = tmp()
    const dir = ensureDefendDir(root)
    expect(dir).toBe(join(root, DEFEND_DIR))
    for (const rel of [".nomark", ".nomark/private", DEFEND_DIR]) expect([rel, statSync(join(root, rel)).mode & 0o777]).toEqual([rel, 0o700])
  })

  it("leaves the mode of directories that already exist", () => {
    const root = tmp()
    mkdirSync(join(root, ".nomark"), { mode: 0o755 })
    ensureDefendDir(root)
    expect(statSync(join(root, ".nomark")).mode & 0o777).toBe(0o755)
  })

  it.each([".nomark", ".nomark/private", DEFEND_DIR])("refuses when %s is a link, and creates nothing behind it", (rel) => {
    const root = tmp()
    const outside = tmp()
    const parent = join(root, rel, "..")
    mkdirSync(parent, { recursive: true })
    symlinkSync(outside, join(root, rel))
    expect(() => ensureDefendDir(root)).toThrow(`${rel} is a symbolic link or not a directory; the defender will not write through it`)
    expect(readdirSync(outside)).toEqual([])
  })

  it("refuses when a file stands where a directory should be", () => {
    const root = tmp()
    writeFileSync(join(root, ".nomark"), "x")
    expect(() => ensureDefendDir(root)).toThrow(DefendFileError)
  })

  it("throws DefendFileError keeping the code when a component cannot be created", () => {
    const file = join(tmp(), "file")
    writeFileSync(file, "x")
    expect(() => ensureDefendDir(join(file, "root"))).toThrow(expect.objectContaining({ name: "DefendFileError", code: "ENOTDIR" }))
  })
})

describe("checkDefendDir", () => {
  it.each([".nomark", ".nomark/private", DEFEND_DIR])("refuses when %s is a link, with the wording ensureDefendDir uses, and creates nothing", (rel) => {
    const root = tmp()
    const outside = tmp()
    mkdirSync(join(root, rel, ".."), { recursive: true })
    symlinkSync(outside, join(root, rel))
    expect(() => checkDefendDir(root)).toThrow(new DefendFileError(`${rel} is a symbolic link or not a directory; the defender will not write through it`))
    expect(readdirSync(outside)).toEqual([])
  })

  it("refuses a file where a directory should be", () => {
    const root = tmp()
    mkdirSync(join(root, ".nomark"))
    writeFileSync(join(root, ".nomark/private"), "x")
    expect(() => checkDefendDir(root)).toThrow(DefendFileError)
  })

  it("accepts absent components and real directories, and creates nothing", () => {
    const root = tmp()
    expect(() => checkDefendDir(root)).not.toThrow()
    expect(readdirSync(root)).toEqual([])
    mkdirSync(join(root, ".nomark/private"), { recursive: true })
    expect(() => checkDefendDir(root)).not.toThrow()
    expect(readdirSync(join(root, ".nomark/private"))).toEqual([])
    ensureDefendDir(root)
    expect(() => checkDefendDir(root)).not.toThrow()
  })
})

describe("appendOwn and writeOwn", () => {
  it("appendOwn creates the file 0600 and appends", () => {
    const p = join(tmp(), "ledger.jsonl")
    appendOwn(p, "a\n", "the decision ledger")
    appendOwn(p, "b\n", "the decision ledger")
    expect(readFileSync(p, "utf8")).toBe("a\nb\n")
    expect(statSync(p).mode & 0o777).toBe(0o600)
  })

  it("appendOwn refuses a link, creating nothing at its target", () => {
    const dir = tmp()
    const outside = tmp()
    symlinkSync(join(outside, "planted"), join(dir, "ledger.jsonl"))
    expect(() => appendOwn(join(dir, "ledger.jsonl"), "x\n", "the decision ledger")).toThrow(DefendFileError)
    expect(readdirSync(outside)).toEqual([])
  })

  it("appendOwn refuses a file with a second name, a FIFO and a directory, and writes to none of them", () => {
    const dir = tmp()
    writeFileSync(join(dir, "victim"), "keep\n")
    linkSync(join(dir, "victim"), join(dir, "ledger.jsonl"))
    execFileSync("mkfifo", [join(dir, "fifo")])
    expect(() => appendOwn(join(dir, "ledger.jsonl"), "x\n", "the decision ledger")).toThrow(DefendFileError)
    expect(() => appendOwn(join(dir, "fifo"), "x\n", "the decision ledger")).toThrow(DefendFileError)
    expect(() => appendOwn(dir, "x\n", "the decision ledger")).toThrow(DefendFileError)
    expect(readFileSync(join(dir, "victim"), "utf8")).toBe("keep\n")
  })

  it("writeOwn lands the text 0600 and leaves no temporary file", () => {
    const dir = tmp()
    writeOwn(dir, "state.json", "{}\n")
    expect(readFileSync(join(dir, "state.json"), "utf8")).toBe("{}\n")
    expect(statSync(join(dir, "state.json")).mode & 0o777).toBe(0o600)
    expect(readdirSync(dir)).toEqual(["state.json"])
  })

  it("writeOwn replaces a link at the name instead of writing through it", () => {
    const dir = tmp()
    const outside = join(tmp(), "victim")
    writeFileSync(outside, "keep\n")
    symlinkSync(outside, join(dir, "state.json"))
    writeOwn(dir, "state.json", "{}\n")
    expect(readFileSync(outside, "utf8")).toBe("keep\n")
    expect(lstatSync(join(dir, "state.json")).isSymbolicLink()).toBe(false)
    expect(existsSync(join(dir, "state.json"))).toBe(true)
  })

  it("writeOwn throws DefendFileError keeping the code when a directory holds the name, and leaves no temporary file", () => {
    const dir = tmp()
    mkdirSync(join(dir, "patch-plan.json"))
    expect(() => writeOwn(dir, "patch-plan.json", "{}\n")).toThrow(expect.objectContaining({ name: "DefendFileError", code: "EISDIR" }))
    expect(() => writeOwn(dir, "patch-plan.json", "{}\n")).toThrow(DefendFileError)
    expect(readdirSync(dir)).toEqual(["patch-plan.json"])
  })

  it("writeOwn and appendOwn throw DefendFileError keeping the code when the directory is gone", () => {
    const gone = join(tmp(), "gone")
    expect(() => writeOwn(gone, "state.json", "{}\n")).toThrow(expect.objectContaining({ name: "DefendFileError", code: "ENOENT" }))
    expect(() => appendOwn(join(gone, "ledger.jsonl"), "x\n", "the decision ledger")).toThrow(
      expect.objectContaining({ name: "DefendFileError", code: "ENOENT" })
    )
  })

  it("a patch plan that cannot be written stops with DefendFileError, so the run does not take it for a worker failure", () => {
    const root = tmp()
    mkdirSync(join(ensureDefendDir(root), PATCH_PLAN_FILENAME))
    expect(() => writePatchPlan(root, buildPatchPlan([], new Date("2026-12-01T00:00:00.000Z")))).toThrow(DefendFileError)
  })
})
