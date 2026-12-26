// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// The four signed memory surfaces + file enumeration (SEC-US-014).
//
// progress.md and the resource graph are deliberately NOT here — signing for
// those is deferred to canary coverage only (Clarifications 2026-07-19).

import { existsSync, readdirSync, statSync } from "node:fs"
import { join, relative, sep } from "node:path"

import type { MemorySurface } from "./types.js"

/** The MEE trust ledger — the JSONL signed surface (chained per-entry, not whole-file). */
export const MEE_LEDGER_PATH = ".nomark/metrics/trust/ledger.jsonl"

export type SurfaceKind = "dir" | "file" | "jsonl"

export type SurfaceSpec = {
  readonly surface: MemorySurface
  readonly kind: SurfaceKind
  /** Repo-relative root: a directory (dir), a single file (file/jsonl). */
  readonly root: string
}

export const SIGNED_SURFACES: readonly SurfaceSpec[] = [
  { surface: "memory", kind: "dir", root: ".nomark/memory" },
  { surface: "instincts", kind: "dir", root: "tasks/instincts" },
  { surface: "lessons", kind: "file", root: "tasks/lessons.md" },
  { surface: "mee-ledger", kind: "jsonl", root: MEE_LEDGER_PATH },
]

function toPosix(p: string): string {
  return sep === "/" ? p : p.split(sep).join("/")
}

function walkFiles(dir: string): string[] {
  const out: string[] = []
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name)
    if (entry.isDirectory()) out.push(...walkFiles(full))
    else if (entry.isFile()) out.push(full)
  }
  return out
}

/**
 * Every current file (repo-relative POSIX path) belonging to the whole-file
 * signed surfaces (dir + file kinds). JSONL surfaces are excluded — they chain
 * per-entry rather than being verified as a whole file.
 */
export function listSurfaceFiles(root: string): Array<{ surface: MemorySurface; path: string }> {
  const results: Array<{ surface: MemorySurface; path: string }> = []
  for (const spec of SIGNED_SURFACES) {
    if (spec.kind === "jsonl") continue
    const abs = join(root, spec.root)
    if (!existsSync(abs)) continue
    const st = statSync(abs)
    if (spec.kind === "file" && st.isFile()) {
      results.push({ surface: spec.surface, path: spec.root })
    } else if (spec.kind === "dir" && st.isDirectory()) {
      for (const file of walkFiles(abs)) {
        results.push({ surface: spec.surface, path: toPosix(relative(root, file)) })
      }
    }
  }
  return results
}
