// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Export-leg half of SEC-US-018 — see ./types.ts for the design rationale.
// Mirrored (kept in sync by hand, same convention as governance-capture.cjs's
// SECRET_PATTERNS floor) in scripts/sync-memory-verify.cjs so the
// CommonJS hook (graph-portfolio-sync.cjs) can stamp attribution without a
// build step.

import { createHash } from "node:crypto"
import { existsSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs"
import { join, relative } from "node:path"

import type { SyncAttribution } from "./types.js"

export const ATTRIBUTION_FILE = "_attribution.json"

export function sha256Hex(input: Buffer | string): string {
  return createHash("sha256").update(input).digest("hex")
}

/** Deterministic key_id from a repo identifier — content-free provenance tag, not a signature. */
export function computeKeyId(repoIdentifier: string): string {
  return `key:${sha256Hex(repoIdentifier).slice(0, 16)}`
}

function listFilesRecursive(dir: string, base: string = dir): string[] {
  if (!existsSync(dir)) return []
  const out: string[] = []
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry)
    const stat = statSync(full)
    if (stat.isDirectory()) {
      out.push(...listFilesRecursive(full, base))
    } else if (stat.isFile() && entry !== ATTRIBUTION_FILE) {
      out.push(relative(base, full))
    }
  }
  return out
}

/** Compute attribution for every file already present under `destDir` — read-only. */
export function buildAttribution(destDir: string, repo: string): SyncAttribution {
  const files: Record<string, string> = {}
  for (const relPath of listFilesRecursive(destDir)) {
    files[relPath] = sha256Hex(readFileSync(join(destDir, relPath)))
  }
  return {
    repo,
    key_id: computeKeyId(repo),
    synced_at: new Date().toISOString(),
    files,
  }
}

/** Compute + write the attribution sidecar into `destDir`. Call after the sync copy completes. */
export function stampAttribution(destDir: string, repo: string): SyncAttribution {
  const attribution = buildAttribution(destDir, repo)
  writeFileSync(join(destDir, ATTRIBUTION_FILE), JSON.stringify(attribution, null, 2))
  return attribution
}
