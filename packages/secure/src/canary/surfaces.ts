// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Memory-surface registry (F-074 SEC-US-017 — Memory Firewall).
//
// The set of repo-relative paths the canary system seeds and verifies. Covers
// every plaintext memory surface that steers future sessions, INCLUDING the two
// deferred-signing surfaces the PRD calls out explicitly — progress.md and the
// resource graph (`.nomark/resources.json`) — which get canary coverage now
// even though provenance signing (US-014) is deferred for them.
//
// A surface is either a single `file` or a `dir` walked for `extensions`.

export type SurfaceKind = "file" | "dir"

export type MemorySurface = {
  name: string
  path: string
  kind: SurfaceKind
  /** dir surfaces only — file extensions considered in-scope. */
  extensions?: readonly string[]
  /** deferred-signing surface (canary coverage only in P3). */
  deferredSigning?: boolean
}

export const DEFAULT_SURFACE_EXTENSIONS: readonly string[] = [
  ".md",
  ".markdown",
  ".json",
  ".jsonl",
  ".ndjson",
  ".txt",
]

export const MEMORY_SURFACES: readonly MemorySurface[] = [
  { name: "memory", path: ".nomark/memory", kind: "dir", extensions: DEFAULT_SURFACE_EXTENSIONS },
  { name: "instincts", path: "tasks/instincts", kind: "dir", extensions: DEFAULT_SURFACE_EXTENSIONS },
  { name: "lessons", path: "tasks/lessons.md", kind: "file" },
  { name: "mee-ledger", path: ".nomark/metrics/trust/ledger.jsonl", kind: "file" },
  { name: "peers", path: ".nomark/peers/archive", kind: "dir", extensions: DEFAULT_SURFACE_EXTENSIONS },
  { name: "sessions", path: ".nomark/sessions", kind: "dir", extensions: DEFAULT_SURFACE_EXTENSIONS },
  // Deferred-signing surfaces — canary coverage only (Clarifications 2026-07-19).
  { name: "progress", path: "progress.md", kind: "file", deferredSigning: true },
  { name: "resource-graph", path: ".nomark/resources.json", kind: "file", deferredSigning: true },
]

export function surfaceByName(name: string): MemorySurface | undefined {
  return MEMORY_SURFACES.find((s) => s.name === name)
}
