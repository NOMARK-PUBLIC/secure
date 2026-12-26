// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Path containment for the defender: an estate-relative path either resolves to a place
// inside the estate, reached without following a symbolic link, or it is refused.
//
// Intent: resolveInside turns an estate-relative POSIX path into an absolute one that a
// worker may act on; isInside answers whether an absolute path lies within the estate.
// Failure Mode: anything malformed, anything that reaches a symbolic link below the root,
// and any component that cannot be examined throws ScopeError, whose message is a
// content-free reason word. isInside returns false when it cannot decide.
// Validation: pnpm exec vitest run src/defend/__tests__/fs-harden.test.ts covers traversal,
// absolute paths, NUL bytes, symlinked leaves and parents, and not-yet-existing leaves.
// Trust Boundary: rel comes from state.json and findings, which anything able to write the
// estate can edit; it is treated as hostile.
// Invariants: the root may itself be reached through a link; no component below it may be
// one. Nothing here writes. A check-then-use race remains for the caller: open the result
// with O_NOFOLLOW.

import { lstatSync, realpathSync } from "node:fs"
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path"

export class ScopeError extends Error {}

function errCode(e: unknown): string | undefined {
  return e instanceof Error && "code" in e && typeof e.code === "string" ? e.code : undefined
}

export function resolveInside(root: string, rel: string, opts: { readonly mustExist?: boolean } = {}): string {
  if (rel === "") throw new ScopeError("empty path")
  if (rel.includes("\0")) throw new ScopeError("NUL byte")
  if (rel.includes("\\")) throw new ScopeError("backslash")
  if (isAbsolute(rel)) throw new ScopeError("absolute path")
  const parts = rel.split("/")
  if (parts.some((p) => p === "" || p === "." || p === "..")) throw new ScopeError("dot segment")
  let cur: string
  try {
    cur = realpathSync(root)
  } catch {
    throw new ScopeError("estate root unavailable")
  }
  for (const [i, part] of parts.entries()) {
    cur = join(cur, part)
    try {
      if (lstatSync(cur).isSymbolicLink()) throw new ScopeError("symbolic link")
    } catch (e) {
      if (e instanceof ScopeError) throw e
      if (errCode(e) === "ENOENT" && opts.mustExist === false) return join(cur, ...parts.slice(i + 1))
      throw new ScopeError(errCode(e) === "ENOENT" ? "missing" : "unresolvable")
    }
  }
  return cur
}

export function isInside(root: string, abs: string): boolean {
  let realRoot: string
  try {
    realRoot = realpathSync(root)
  } catch {
    return false
  }
  let p = resolve(abs)
  const tail: string[] = []
  let real: string
  for (;;) {
    try {
      real = realpathSync(p)
      break
    } catch (e) {
      const parent = dirname(p)
      if (errCode(e) !== "ENOENT" || parent === p) return false
      tail.unshift(basename(p))
      p = parent
    }
  }
  const rel = relative(realRoot, join(real, ...tail))
  return rel === "" || (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel))
}
