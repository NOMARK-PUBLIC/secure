// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// F-074 SEC-US-011 — repo-wide DLP scan surface.
//
// Backs `nomark-secure dlp scan <dir>` and the retroactive-audit tooling used
// against .nomark/memory/ and .nomark/sessions/. Walks a directory, classifies
// every readable text file with the SEC-US-007 default detection engine, and
// aggregates findings per data class. Content-free by construction — findings
// carry `span_hash` only (PRD FR-8), never the matched plaintext.

import { readdirSync, readFileSync, statSync } from "node:fs"
import { join } from "node:path"
import { defaultEngine } from "../detect/default-engine.js"

const IGNORED_DIR_NAMES = new Set(["node_modules", ".git", "dist"])

export type ScanFinding = {
  readonly file: string
  readonly class: string
  readonly detector: string
  readonly span_hash: string
}

export type ScanReport = {
  readonly scanned: number
  readonly filesWithFindings: number
  readonly findings: readonly ScanFinding[]
  /** content-free per-class counts — the shape safe to paste into evidence. */
  readonly countsByClass: Readonly<Record<string, number>>
}

function walk(target: string): string[] {
  const st = statSync(target)
  if (st.isFile()) return [target]
  if (!st.isDirectory()) return []
  const out: string[] = []
  for (const entry of readdirSync(target, { withFileTypes: true })) {
    if (IGNORED_DIR_NAMES.has(entry.name)) continue
    const full = join(target, entry.name)
    if (entry.isDirectory()) out.push(...walk(full))
    else if (entry.isFile()) out.push(full)
  }
  return out
}

/** Classify every file under `target` (file or dir) with the default DLP engine. */
export function scanDir(target: string): ScanReport {
  const files = walk(target)
  const findings: ScanFinding[] = []
  const countsByClass: Record<string, number> = {}
  let scanned = 0
  let filesWithFindings = 0

  for (const file of files) {
    let content: string
    try {
      content = readFileSync(file, "utf8")
    } catch {
      continue // unreadable (e.g. binary/permission) — skip, not a scan failure
    }
    scanned++
    const result = defaultEngine.detect(content, { source: file })
    if (result.matches.length > 0) {
      filesWithFindings++
      for (const m of result.matches) {
        findings.push({ file, class: m.class, detector: m.detector, span_hash: m.span_hash })
        countsByClass[m.class] = (countsByClass[m.class] ?? 0) + 1
      }
    }
  }

  return { scanned, filesWithFindings, findings, countsByClass }
}
