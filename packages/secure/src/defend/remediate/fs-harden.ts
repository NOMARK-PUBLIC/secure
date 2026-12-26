// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// The fs-harden worker: tightens file and directory modes inside the estate.
//
// Intent: bring each target to at most 0600 (file) or 0700 (directory) by removing
// permission bits, counting only the targets it actually changed.
// Failure Mode: never throws. A target that is malformed, outside the estate, a symbolic
// link or below one, a file with a second hard link, missing, of the wrong kind, swapped
// while it was being checked, or that cannot be changed is refused and counted; the rest
// still run, and ok is false. On win32 nothing runs and the result says
// skipped, never fixed.
// Validation: pnpm exec vitest run src/defend/__tests__/fs-harden.test.ts.
// Trust Boundary: target paths come from the defender's state, which is untrusted; each is
// contained by resolveInside and opened with O_NOFOLLOW, and modes are changed through the
// open descriptor (fchmod), never by path.
// Invariants: the new mode is the old mode masked by the ceiling, so a bit is only ever
// removed. Every opened descriptor is closed. detail holds counts and reason words only.

import { closeSync, constants, fchmodSync, fstatSync, lstatSync, openSync } from "node:fs"
import type { Stats } from "node:fs"
import { ScopeError, resolveInside } from "../scope.js"
import type { WorkerResult } from "../types.js"

export type HardenTarget = { readonly path: string; readonly kind: "file" | "dir" }

export const FILE_MODE = 0o600
export const DIR_MODE = 0o700

// The path is resolved once before the open and again after it. A parent swapped for a link in
// between fails the second resolve, and a path swapped back cannot name the object we opened.
function sameObject(root: string, rel: string, opened: Stats): boolean {
  try {
    const now = lstatSync(resolveInside(root, rel))
    return now.dev === opened.dev && now.ino === opened.ino
  } catch {
    return false
  }
}

function hardenOne(root: string, target: HardenTarget): boolean | string {
  let abs: string
  try {
    abs = resolveInside(root, target.path)
  } catch (e) {
    return e instanceof ScopeError ? e.message : "unresolvable"
  }
  const isDir = target.kind === "dir"
  let fd: number
  try {
    // O_NONBLOCK: a FIFO planted where a file is expected must not hang the worker.
    fd = openSync(abs, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK | (isDir ? constants.O_DIRECTORY : 0))
  } catch (e) {
    const code = e instanceof Error && "code" in e ? e.code : undefined
    return code === "ELOOP" ? "symbolic link" : code === "ENOTDIR" ? "wrong kind" : "unopenable"
  }
  try {
    const st = fstatSync(fd)
    if (isDir ? !st.isDirectory() : !st.isFile()) return "wrong kind"
    // A second name for the same file may lie outside the estate; its mode is not ours to change.
    if (!isDir && st.nlink > 1) return "hard link"
    if (!sameObject(root, target.path, st)) return "moved during check"
    const current = st.mode & 0o7777
    const next = current & (isDir ? DIR_MODE : FILE_MODE)
    if (next === current) return false
    fchmodSync(fd, next)
    return true
  } catch {
    return "unchangeable"
  } finally {
    closeSync(fd)
  }
}

export function hardenPaths(root: string, targets: readonly HardenTarget[], platform: string = process.platform): WorkerResult {
  if (platform === "win32") return { ok: false, changed: 0, detail: "skipped: POSIX file modes are not available on win32" }
  let changed = 0
  const reasons: string[] = []
  for (const target of targets) {
    const outcome = hardenOne(root, target)
    if (outcome === true) changed++
    else if (typeof outcome === "string") reasons.push(outcome)
  }
  const head = `${changed} of ${targets.length} paths tightened`
  if (reasons.length === 0) return { ok: true, changed, detail: head }
  return { ok: false, changed, detail: `${head}; ${reasons.length} refused (${[...new Set(reasons)].join(", ")})` }
}
