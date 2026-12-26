// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// The one way the defender opens files it reads from a hostile estate and the files it owns.
//
// Intent: a link or special file planted where the defender reads or writes can neither send
// a write outside the estate nor hang or exhaust a read. A repository can commit a symbolic
// link at any path, including .nomark/private/defend/state.json, so every one of these paths
// is hostile until it is opened and examined.
// Failure Mode: readBounded never throws and never blocks: it returns the bytes or the reason
// it refused. readOwn, checkDefendDir, ensureDefendDir, appendOwn and writeOwn throw
// DefendFileError for every refusal and every file-system failure, keeping the error code
// where there is one; its message names the defender's own file and nothing read from it, and
// the run stops. checkDefendDir is the readers' check: a component of the defender directory
// that exists and is not a real directory is refused with ensureDefendDir's wording, and
// nothing is created.
// Validation: pnpm exec vitest run src/defend/__tests__/files.test.ts covers a link to a
// file outside the estate, a FIFO, a device, an oversize file, linked directory components
// for readers and writers, and a failed write keeping its code.
// Trust Boundary: every path here may be attacker-shaped. A file is opened once, without
// following a link at the leaf and without blocking, and its type and size are taken from
// that descriptor, so what was checked is what is read.
// Invariants: a read returns at most maxBytes. A write lands only in a regular file with one
// name, inside a directory every component of which was seen to be a real directory. A
// reader that calls checkDefendDir first reads nothing through a linked component.

import { randomBytes } from "node:crypto"
import { closeSync, constants, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, readSync, renameSync, rmSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { DEFEND_DIR } from "./types.js"

export class DefendFileError extends Error {
  override name = "DefendFileError"
  /** The file-system error code behind the refusal, when there was one. */
  readonly code: string | undefined

  constructor(message: string, code?: string) {
    super(message)
    this.code = code
  }
}

/** `code` is the file-system error code behind an "unreadable" refusal, when there was one. */
export type BoundedRead =
  | { readonly data: Buffer }
  | { readonly refused: "absent" | "link" | "special" | "large" | "unreadable"; readonly code?: string }

function unreadable(e: unknown): BoundedRead {
  const code = errCode(e)
  return typeof code === "string" ? { refused: "unreadable", code } : { refused: "unreadable" }
}

const NOFOLLOW = constants.O_NOFOLLOW ?? 0
const NONBLOCK = constants.O_NONBLOCK ?? 0

function errCode(e: unknown): unknown {
  return e instanceof Error && "code" in e ? e.code : undefined
}

/** A DefendFileError passes through; any other failure becomes one that keeps its code. */
function fileError(e: unknown, message: string): DefendFileError {
  if (e instanceof DefendFileError) return e
  const code = errCode(e)
  return typeof code === "string" ? new DefendFileError(`${message} (${code})`, code) : new DefendFileError(message)
}

function notADirectory(rel: string): DefendFileError {
  return new DefendFileError(`${rel} is a symbolic link or not a directory; the defender will not write through it`)
}

/** `follow` is for a path the operator named on the command line; estate paths are never followed. */
export function readBounded(path: string, maxBytes: number, follow = false): BoundedRead {
  let fd: number
  try {
    fd = openSync(path, constants.O_RDONLY | NONBLOCK | (follow ? 0 : NOFOLLOW))
  } catch (e) {
    const code = errCode(e)
    if (code === "ENOENT" || code === "ENOTDIR") return { refused: "absent" }
    return code === "ELOOP" || code === "EMLINK" ? { refused: "link" } : unreadable(e)
  }
  try {
    const st = fstatSync(fd)
    if (!st.isFile()) return { refused: "special" }
    if (st.size > maxBytes) return { refused: "large" }
    const buf = Buffer.alloc(st.size)
    let got = 0
    while (got < st.size) {
      const n = readSync(fd, buf, got, st.size - got, got)
      if (n === 0) break
      got += n
    }
    return { data: buf.subarray(0, got) }
  } catch (e) {
    return unreadable(e)
  } finally {
    closeSync(fd)
  }
}

/** The text of one of the defender's own files, or null when it does not exist yet. */
export function readOwn(path: string, maxBytes: number, what: string): string | null {
  const read = readBounded(path, maxBytes)
  if ("data" in read) return read.data.toString("utf8")
  if (read.refused === "absent") return null
  const cannot = read.code === undefined ? "cannot be read" : `cannot be read (${read.code})`
  const why = { link: "is a symbolic link", special: "is not a regular file", large: `is larger than ${maxBytes} bytes`, unreadable: cannot }
  throw new DefendFileError(`${what} ${why[read.refused]}; the defender will not use it`, read.code)
}

function defendDirParts(root: string): { readonly path: string; readonly rel: string }[] {
  const parts = DEFEND_DIR.split("/")
  return parts.map((_, i) => ({ path: join(root, ...parts.slice(0, i + 1)), rel: parts.slice(0, i + 1).join("/") }))
}

/** Returns the defender directory once every component down to it is a real directory, creating the missing ones 0700. */
export function ensureDefendDir(root: string): string {
  let dir = root
  for (const { path, rel } of defendDirParts(root)) {
    try {
      mkdirSync(path, { mode: 0o700 })
    } catch (e) {
      if (errCode(e) !== "EEXIST") throw fileError(e, `${rel} cannot be created`)
    }
    let isDir: boolean
    try {
      isDir = lstatSync(path).isDirectory()
    } catch (e) {
      throw fileError(e, `${rel} cannot be examined`)
    }
    if (!isDir) throw notADirectory(rel)
    dir = path
  }
  return dir
}

/** For a reader: refuses a component of the defender directory that exists and is not a real directory. Creates nothing; an absent component is fine. */
export function checkDefendDir(root: string): void {
  for (const { path, rel } of defendDirParts(root)) {
    let isDir: boolean
    try {
      isDir = lstatSync(path).isDirectory()
    } catch (e) {
      if (errCode(e) === "ENOENT") return
      throw fileError(e, `${rel} cannot be examined`)
    }
    if (!isDir) throw notADirectory(rel)
  }
}

export function appendOwn(path: string, text: string, what: string): void {
  let fd: number
  try {
    fd = openSync(path, constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT | NOFOLLOW | NONBLOCK, 0o600)
  } catch (e) {
    throw fileError(e, `${what} is a symbolic link or cannot be opened; the defender will not write to it`)
  }
  try {
    try {
      const st = fstatSync(fd)
      if (!st.isFile() || st.nlink !== 1) throw new DefendFileError(`${what} is not a regular file with one name; the defender will not write to it`)
      writeFileSync(fd, text)
    } finally {
      closeSync(fd)
    }
  } catch (e) {
    throw fileError(e, `${what} cannot be written`)
  }
}

/** Lands the whole text or nothing: a new 0600 file, synced, then renamed over the name. A link at the name is replaced, not followed. */
export function writeOwn(dir: string, name: string, text: string): void {
  const tmp = join(dir, `.${name}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`)
  let fd: number
  try {
    fd = openSync(tmp, "wx", 0o600)
  } catch (e) {
    throw fileError(e, `${name} cannot be written in the defender directory`)
  }
  try {
    try {
      writeFileSync(fd, text)
      fsyncSync(fd)
    } finally {
      closeSync(fd)
    }
    renameSync(tmp, join(dir, name))
  } catch (e) {
    try {
      rmSync(tmp, { force: true })
    } catch {
      // The write already failed; that failure is the one to report.
    }
    throw fileError(e, `${name} cannot be written in the defender directory`)
  }
}
