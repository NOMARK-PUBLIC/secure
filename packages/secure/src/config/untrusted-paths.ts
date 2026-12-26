// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Designated-untrusted path registry (F-073 SEC-US-002).
//
// File reads from these locations carry attacker-controlled content into
// context (vendored dependencies, downloads) and must be classified by the
// PostToolUse guard before the result is trusted. The default list is
// config-overridable: a repo may add paths (never removes the floor) via
// `.nomark/config/secure-untrusted-paths.json` or an inline override.

import { existsSync, readFileSync } from "node:fs"
import { join } from "node:path"

// Default floor — dependency trees and download sinks. Matched on path
// segments, so a file merely *named* like one of these does not match.
export const DEFAULT_UNTRUSTED_PATHS: readonly string[] = [
  "node_modules",
  "vendor",
  "third_party",
  "third-party",
  "bower_components",
  "downloads",
  "Downloads",
]

export type UntrustedPathConfig = {
  paths: string[]
}

function normalizeSegments(filePath: string): string[] {
  // Split on both POSIX and Windows separators in one pass; drop empties and
  // "." so a leading "./" or an absolute path yields no phantom segments.
  return filePath.split(/[\\/]+/).filter((s) => s.length > 0 && s !== ".")
}

// Read the repo-level override, if present. The override is additive: its
// paths join the default floor, never replace it (the floor cannot be weakened,
// mirroring the settings.json deny-list floor rule).
export function loadUntrustedConfig(root?: string, extra?: string[]): UntrustedPathConfig {
  const base = new Set<string>(DEFAULT_UNTRUSTED_PATHS)
  const resolvedRoot = root ?? process.env.NOMARK_QUARANTINE_ROOT ?? process.cwd()
  const cfgFile = join(resolvedRoot, ".nomark", "config", "secure-untrusted-paths.json")
  if (existsSync(cfgFile)) {
    try {
      const parsed = JSON.parse(readFileSync(cfgFile, "utf8")) as { paths?: unknown }
      if (Array.isArray(parsed.paths)) {
        for (const p of parsed.paths) if (typeof p === "string" && p.length > 0) base.add(p)
      }
    } catch {
      // Malformed config never removes the floor — fall through with defaults.
    }
  }
  if (extra) for (const p of extra) if (typeof p === "string" && p.length > 0) base.add(p)
  return { paths: [...base] }
}

// True when `filePath` lies within a designated-untrusted directory. A config
// entry matches either as a single segment (e.g. "node_modules") anywhere in
// the path, or as a contiguous multi-segment prefix run (e.g. "external/incoming").
export function isUntrustedPath(filePath: string, config?: UntrustedPathConfig): boolean {
  if (typeof filePath !== "string" || filePath.length === 0) return false
  const paths = config?.paths ?? [...DEFAULT_UNTRUSTED_PATHS]
  const segments = normalizeSegments(filePath)
  for (const entry of paths) {
    const entrySegs = normalizeSegments(entry)
    if (entrySegs.length === 0) continue
    for (let i = 0; i + entrySegs.length <= segments.length; i++) {
      let match = true
      for (let j = 0; j < entrySegs.length; j++) {
        if (segments[i + j] !== entrySegs[j]) {
          match = false
          break
        }
      }
      if (match) return true
    }
  }
  return false
}
