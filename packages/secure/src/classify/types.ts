// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
export type Verdict = "benign" | "suspicious"

export type Category = "imperative-directive" | "role-switch" | "base64-payload" | "contact-lure"

export type ClassifyResult = {
  verdict: Verdict
  confidence: number
  category: Category | null
  matchedRule: string | null
}

export type ClassifyOptions = {
  source?: string
}

export type PatternSeverity = "high" | "low"

export type PatternRule = {
  id: string
  severity: PatternSeverity
  regex: string
  flags?: string
}

export type PatternsData = {
  version: number
  source_allowlist: string[]
  rules: Record<Category, PatternRule[]>
}
