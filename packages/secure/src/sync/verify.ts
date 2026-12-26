// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Pull-leg half of SEC-US-018 — see ./types.ts for the design rationale.
// Mirrored in scripts/sync-memory-verify.cjs (the CommonJS twin the /sync
// pull commands actually invoke; see .claude/skills/sync/SKILL.md).

import { existsSync, readFileSync, readdirSync, statSync } from "node:fs"
import { join } from "node:path"

import { ATTRIBUTION_FILE, sha256Hex } from "./attribution.js"
import type { SyncAttribution, SyncVerifyResult } from "./types.js"

function reject(reason: string, repo: string | null = null): SyncVerifyResult {
  return { verified: false, repo, reason, checked: 0, failed: [] }
}

/** Verify a single synced project directory against its `_attribution.json` sidecar. */
export function verifyAttribution(destDir: string): SyncVerifyResult {
  const attrPath = join(destDir, ATTRIBUTION_FILE)
  if (!existsSync(attrPath)) {
    return reject("missing _attribution.json")
  }

  let attribution: SyncAttribution
  try {
    attribution = JSON.parse(readFileSync(attrPath, "utf8")) as SyncAttribution
  } catch {
    return reject("unparsable _attribution.json")
  }

  if (!attribution.repo || typeof attribution.repo !== "string") {
    return reject("missing repo attribution")
  }
  if (!attribution.key_id || typeof attribution.key_id !== "string") {
    return reject("missing key_id attribution", attribution.repo)
  }

  const failed: string[] = []
  let checked = 0
  for (const [relPath, expectedHash] of Object.entries(attribution.files ?? {})) {
    checked++
    const filePath = join(destDir, relPath)
    if (!existsSync(filePath)) {
      failed.push(relPath)
      continue
    }
    if (sha256Hex(readFileSync(filePath)) !== expectedHash) {
      failed.push(relPath)
    }
  }

  if (failed.length > 0) {
    return {
      verified: false,
      repo: attribution.repo,
      reason: `content hash mismatch for ${failed.length} file(s)`,
      checked,
      failed,
    }
  }

  return { verified: true, repo: attribution.repo, reason: null, checked, failed: [] }
}

/** Verify every project directory under a portfolio's `projects/` root. */
export function verifyPortfolio(portfolioProjectsDir: string): Record<string, SyncVerifyResult> {
  const results: Record<string, SyncVerifyResult> = {}
  if (!existsSync(portfolioProjectsDir)) return results
  for (const entry of readdirSync(portfolioProjectsDir)) {
    const projectDir = join(portfolioProjectsDir, entry)
    if (!statSync(projectDir).isDirectory()) continue
    results[entry] = verifyAttribution(projectDir)
  }
  return results
}
