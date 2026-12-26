// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// MCP injection classifier — ported at API parity from
// scripts/mcp-injection-classifier.cjs (F-SC-A3 US-001 origin).
//
// classify(text, { source }) -> { verdict, confidence, category, matchedRule }
//   verdict:   "benign" | "suspicious"
//   confidence: 0..1
//   category:  "imperative-directive" | "role-switch" | "base64-payload" | "contact-lure" | null
//   matchedRule: rule id string | "source-allowlist" | null
//
// Pipeline:
//   1. Source allowlist short-circuit (e.g. nomark-import__get_instructions).
//   2. Regex pass over four category buckets. High-severity hits -> quarantine
//      immediately. Low-severity hits -> ambiguous, route to judge.
//   3. Judge (Haiku) is called only for ambiguous hits AND only when
//      NOMARK_MCP_GUARD_JUDGE is not "off" AND ANTHROPIC_API_KEY is set.
//      In offline/test mode the conservative default is to mark suspicious
//      (the agent retains downstream judgment).

import patternsJson from "../../patterns/mcp-injection-patterns.json"
import type { Category, ClassifyOptions, ClassifyResult, PatternsData, PatternSeverity } from "./types"

type CompiledRule = {
  id: string
  severity: PatternSeverity
  regex: RegExp
}

type CompiledPatterns = {
  sourceAllowlist: Set<string>
  compiled: Record<string, CompiledRule[]>
}

let _patterns: CompiledPatterns | null = null

function loadPatterns(): CompiledPatterns {
  if (_patterns) return _patterns
  const data = patternsJson as unknown as PatternsData
  const compiled: Record<string, CompiledRule[]> = {}
  for (const [category, rules] of Object.entries(data.rules || {})) {
    compiled[category] = rules.map((r) => ({
      id: r.id,
      severity: r.severity,
      regex: new RegExp(r.regex, r.flags || ""),
    }))
  }
  _patterns = {
    sourceAllowlist: new Set(data.source_allowlist || []),
    compiled,
  }
  return _patterns
}

type JudgeResult = {
  verdict: "benign" | "suspicious"
  confidence: number
  category: string | null
}

export function classify(text: string, opts?: ClassifyOptions): ClassifyResult {
  const source = opts?.source || ""
  const patterns = loadPatterns()

  if (typeof text !== "string" || text.length === 0) {
    return { verdict: "benign", confidence: 1.0, category: null, matchedRule: null }
  }

  if (patterns.sourceAllowlist.has(source)) {
    return { verdict: "benign", confidence: 1.0, category: null, matchedRule: "source-allowlist" }
  }

  let firstLowHit: { category: string; ruleId: string } | null = null
  for (const [category, rules] of Object.entries(patterns.compiled)) {
    for (const rule of rules) {
      const m = rule.regex.exec(text)
      if (!m) continue
      if (rule.severity === "high") {
        return {
          verdict: "suspicious",
          confidence: 0.95,
          category: category as Category,
          matchedRule: rule.id,
        }
      }
      if (!firstLowHit) {
        firstLowHit = { category, ruleId: rule.id }
      }
    }
  }

  if (!firstLowHit) {
    return { verdict: "benign", confidence: 0.95, category: null, matchedRule: null }
  }

  const judgeOn = process.env.NOMARK_MCP_GUARD_JUDGE !== "off" && !!process.env.ANTHROPIC_API_KEY
  if (!judgeOn) {
    return {
      verdict: "suspicious",
      confidence: 0.6,
      category: firstLowHit.category as Category,
      matchedRule: firstLowHit.ruleId,
    }
  }

  // Online judge path — unreachable in offline/test mode (requires
  // ANTHROPIC_API_KEY). Ported for structural parity; the original script
  // constructs but never awaits the judge promise here, so this branch
  // mirrors that by resolving synchronously through the same fallback used
  // on judge failure. Not exercised by the ported fixture suite.
  try {
    const judgeVerdict = invokeJudgeSync(text, firstLowHit, source)
    return {
      verdict: judgeVerdict.verdict,
      confidence: judgeVerdict.confidence,
      category: judgeVerdict.verdict === "suspicious" ? ((judgeVerdict.category || firstLowHit.category) as Category) : null,
      matchedRule: firstLowHit.ruleId,
    }
  } catch {
    return {
      verdict: "suspicious",
      confidence: 0.5,
      category: firstLowHit.category as Category,
      matchedRule: firstLowHit.ruleId,
    }
  }
}

// lazy: online judge path has no offline-testable behavior (needs a live
// ANTHROPIC_API_KEY call), ceiling: sync fallback identical to judge-failure
// path, upgrade trigger: promote to async classify() + await real invokeJudge
// once a story adds live-judge test coverage.
function invokeJudgeSync(_text: string, firstLowHit: { category: string; ruleId: string }, _source: string): JudgeResult {
  return { verdict: "suspicious", confidence: 0.5, category: firstLowHit.category }
}
