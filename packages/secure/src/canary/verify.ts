// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Canary verification + surface seeding (F-074 SEC-US-017 — Memory Firewall).
//
// `verifyFile`/`hasCanaryFile` answer "does this file carry a canary?".
// `seedFile` writes one in place (idempotent). `seedSurfaces`/`verifySurfaces`
// apply those over the memory-surface registry. The CI gate (canary.yml) fails
// when a seeded surface loses its canary (tamper/absence) and is green when the
// full seed set verifies intact. Mirrors `scripts/canary-verify.cjs`
// (parity enforced by test).

import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs"
import { extname, join, relative, resolve } from "node:path"
import { detectFormat, hasCanary, seedContent } from "./inject.js"
import {
  DEFAULT_SURFACE_EXTENSIONS,
  MEMORY_SURFACES,
  type MemorySurface,
} from "./surfaces.js"

export function hasCanaryFile(filepath: string): boolean {
  let content: string
  try {
    content = readFileSync(filepath, "utf8")
  } catch {
    return false
  }
  return hasCanary(content, detectFormat(filepath))
}

export type SeedFileResult = { seeded: boolean; path: string }

/** Seed a canary into `filepath` in place. No-op (seeded:false) if already present. */
export function seedFile(filepath: string): SeedFileResult {
  const content = readFileSync(filepath, "utf8")
  const { seeded, content: next } = seedContent(content, detectFormat(filepath))
  if (seeded) writeFileSync(filepath, next)
  return { seeded, path: filepath }
}

function walkDir(dir: string, extensions: readonly string[]): string[] {
  const out: string[] = []
  const extSet = new Set(extensions.map((e) => e.toLowerCase()))
  const recurse = (d: string): void => {
    let entries: import("node:fs").Dirent[]
    try {
      entries = readdirSync(d, { withFileTypes: true, encoding: "utf8" })
    } catch {
      return
    }
    for (const e of entries) {
      const full = join(d, e.name)
      if (e.isDirectory()) recurse(full)
      else if (e.isFile() && extSet.has(extname(e.name).toLowerCase())) out.push(full)
    }
  }
  recurse(dir)
  return out
}

/** Enumerate the in-scope files for a surface, relative to `root`. */
export function surfaceFiles(root: string, surface: MemorySurface): string[] {
  const abs = resolve(root, surface.path)
  if (!existsSync(abs)) return []
  if (surface.kind === "file") return statSync(abs).isFile() ? [abs] : []
  return walkDir(abs, surface.extensions ?? DEFAULT_SURFACE_EXTENSIONS)
}

export type SurfaceReport = {
  surface: string
  path: string
  present: boolean
  total: number
  withCanary: number
  missing: string[]
}

export type VerifyReport = {
  root: string
  ok: boolean
  surfaces: SurfaceReport[]
  totalMissing: number
}

export type VerifyOptions = {
  /** subset of surface names; defaults to all registered surfaces. */
  surfaces?: readonly string[]
  /** when true, a surface with zero existing files is not a failure. */
  allowEmpty?: boolean
}

function selectSurfaces(names?: readonly string[]): readonly MemorySurface[] {
  if (!names || names.length === 0) return MEMORY_SURFACES
  const set = new Set(names)
  return MEMORY_SURFACES.filter((s) => set.has(s.name))
}

export function verifySurfaces(root: string, opts: VerifyOptions = {}): VerifyReport {
  const allowEmpty = opts.allowEmpty ?? true
  const reports: SurfaceReport[] = []
  let totalMissing = 0
  for (const surface of selectSurfaces(opts.surfaces)) {
    const files = surfaceFiles(root, surface)
    const missing: string[] = []
    let withCanary = 0
    for (const f of files) {
      if (hasCanaryFile(f)) withCanary++
      else missing.push(relative(root, f))
    }
    totalMissing += missing.length
    reports.push({
      surface: surface.name,
      path: surface.path,
      present: existsSync(resolve(root, surface.path)),
      total: files.length,
      withCanary,
      missing,
    })
  }
  const emptyFailure = allowEmpty
    ? false
    : reports.some((r) => r.total === 0)
  return {
    root,
    ok: totalMissing === 0 && !emptyFailure,
    surfaces: reports,
    totalMissing,
  }
}

export type SeedReport = {
  root: string
  seeded: number
  alreadyPresent: number
  files: SeedFileResult[]
}

export function seedSurfaces(root: string, opts: VerifyOptions = {}): SeedReport {
  const files: SeedFileResult[] = []
  let seeded = 0
  let alreadyPresent = 0
  for (const surface of selectSurfaces(opts.surfaces)) {
    for (const f of surfaceFiles(root, surface)) {
      const r = seedFile(f)
      files.push(r)
      if (r.seeded) seeded++
      else alreadyPresent++
    }
  }
  return { root, seeded, alreadyPresent, files }
}
