// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Claude Code PostToolUse adapter (F-073 SEC-US-002).
//
// Widens the inbound injection guard from MCP-only to every untrusted channel
// that lands tool output in context:
//   - WebFetch / web-search results
//   - file reads from designated-untrusted paths (node_modules, vendored deps,
//     downloads; config-overridable via config/untrusted-paths.ts)
//   - subagent / child-session return payloads (the Context Firewall boundary)
//
// Pipeline per event:
//   1. Resolve the source type from the tool (and, for reads, the path).
//   2. If the source type carries no untrusted inbound content (e.g. a read
//      inside the repo), pass without classifying.
//   3. If the source is on the per-source allowlist, pass without classifying.
//   4. Classify the content (reusing the SEC-US-001 engine — MCP behavior and
//      its source-allowlist are preserved unchanged).
//   5. High-severity suspicious verdict -> quarantine (fail-closed). Low-severity
//      ambiguous verdict -> flag (surfaced to the agent, not isolated). Benign
//      -> pass.

import { classify } from "../../classify"
import type { ClassifyResult } from "../../classify/types"
import { writeQuarantineRecord } from "../../classify/quarantine"
import { isUntrustedPath, loadUntrustedConfig } from "../../config/untrusted-paths"

export type SourceType = "web-fetch" | "web-search" | "untrusted-file-read" | "subagent-return" | "mcp" | "other"

export type PostToolUseEvent = {
  tool: string
  content: string
  source?: string
  filePath?: string
}

export type PostToolUseAction = "pass" | "flag" | "quarantine"

export type PostToolUseDecision = {
  sourceType: SourceType
  classified: boolean
  result: ClassifyResult | null
  action: PostToolUseAction
  quarantinePath: string | null
  reason: string
}

export type PostToolUseOptions = {
  root?: string
  // Per-source allowlist: sources that bypass classification entirely (trusted
  // domains, trusted subagents, trusted file paths). Matched by exact string.
  allowlist?: string[]
  // Additional designated-untrusted path entries, joined to the default floor.
  untrustedPaths?: string[]
}

// Confidence at/above this is a high-severity (unambiguous regex) verdict —
// the SEC-US-001 engine returns 0.95 for a high-severity rule hit. These are
// fail-closed: quarantined. Lower-confidence suspicious verdicts are ambiguous
// (offline low-severity default) and are flagged, not isolated.
const HIGH_SEVERITY_CONFIDENCE = 0.9

const READ_TOOLS = new Set(["Read", "read_file", "read"])
const SUBAGENT_TOOLS = new Set(["Task", "Agent", "subagent"])

export function resolveSourceType(event: PostToolUseEvent, options?: PostToolUseOptions): SourceType {
  const tool = event.tool || ""
  if (tool.startsWith("mcp__")) return "mcp"
  if (tool === "WebFetch" || tool === "web_fetch") return "web-fetch"
  if (tool === "WebSearch" || tool === "web_search") return "web-search"
  if (SUBAGENT_TOOLS.has(tool)) return "subagent-return"
  if (READ_TOOLS.has(tool)) {
    if (event.filePath) {
      const cfg = loadUntrustedConfig(options?.root, options?.untrustedPaths)
      return isUntrustedPath(event.filePath, cfg) ? "untrusted-file-read" : "other"
    }
    return "other"
  }
  return "other"
}

export function evaluatePostToolUse(event: PostToolUseEvent, options?: PostToolUseOptions): PostToolUseDecision {
  const sourceType = resolveSourceType(event, options)

  if (sourceType === "other") {
    return {
      sourceType,
      classified: false,
      result: null,
      action: "pass",
      quarantinePath: null,
      reason: "source carries no untrusted inbound content (path-not-untrusted or non-inbound tool)",
    }
  }

  const source = event.source ?? event.filePath ?? ""

  if (options?.allowlist && source.length > 0 && options.allowlist.includes(source)) {
    return {
      sourceType,
      classified: false,
      result: null,
      action: "pass",
      quarantinePath: null,
      reason: `source on per-source allowlist: ${source}`,
    }
  }

  const result = classify(event.content, { source })

  if (result.verdict === "benign") {
    return { sourceType, classified: true, result, action: "pass", quarantinePath: null, reason: "benign" }
  }

  // Suspicious. High-severity -> quarantine (fail-closed); low-severity -> flag.
  if (result.confidence >= HIGH_SEVERITY_CONFIDENCE) {
    const { path } = writeQuarantineRecord(
      { sourceType, source, content: event.content, result },
      { root: options?.root }
    )
    return {
      sourceType,
      classified: true,
      result,
      action: "quarantine",
      quarantinePath: path,
      reason: `high-severity ${result.category ?? "injection"} (${result.matchedRule ?? "?"}) quarantined`,
    }
  }

  return {
    sourceType,
    classified: true,
    result,
    action: "flag",
    quarantinePath: null,
    reason: `low-severity ambiguous ${result.category ?? "injection"} flagged for agent review`,
  }
}
