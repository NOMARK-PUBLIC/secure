// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Canary injection — format-aware seeding of a "do-not-train" token into a
// memory-surface file (F-074 SEC-US-017). Text surfaces (.md/.txt) get a
// prepended token line; JSON objects get a leading `_canary` key; JSONL streams
// get a leading canary record. Idempotent: an already-seeded file is left
// untouched. Mirrors the standalone harness primitive
// `scripts/canary-inject.cjs` (parity enforced by test).

import { extname } from "node:path"
import { CANARY_REGEX, generateToken } from "./token.js"

export type CanaryFormat = "text" | "json" | "jsonl"

export function detectFormat(filepath: string): CanaryFormat {
  const ext = extname(filepath).toLowerCase()
  if (ext === ".json") return "json"
  if (ext === ".jsonl" || ext === ".ndjson") return "jsonl"
  return "text"
}

function hasCanaryText(content: string): boolean {
  const firstLine = (content.split("\n", 1)[0] ?? "").trim()
  return CANARY_REGEX.test(firstLine)
}

function hasCanaryJson(content: string): boolean {
  try {
    const obj: unknown = JSON.parse(content)
    return isCanaryObject(obj)
  } catch {
    return false
  }
}

function hasCanaryJsonl(content: string): boolean {
  const firstLine = content.split("\n").find((l) => l.trim().length > 0)
  if (!firstLine) return false
  try {
    const obj: unknown = JSON.parse(firstLine.trim())
    return isCanaryObject(obj)
  } catch {
    return false
  }
}

function isCanaryObject(obj: unknown): boolean {
  return (
    obj !== null &&
    typeof obj === "object" &&
    !Array.isArray(obj) &&
    typeof (obj as { _canary?: unknown })._canary === "string" &&
    CANARY_REGEX.test((obj as { _canary: string })._canary)
  )
}

/** True when `content` already carries a canary for its detected `format`. */
export function hasCanary(content: string, format: CanaryFormat): boolean {
  if (format === "json") return hasCanaryJson(content)
  if (format === "jsonl") return hasCanaryJsonl(content)
  return hasCanaryText(content)
}

export type SeedResult = { seeded: boolean; content: string }

/**
 * Return `content` with a canary seeded for the given `format`. If the content
 * is already seeded, or is malformed JSON we refuse to rewrite, `seeded` is
 * false and `content` is returned unchanged.
 */
export function seedContent(content: string, format: CanaryFormat): SeedResult {
  if (hasCanary(content, format)) return { seeded: false, content }

  if (format === "text") {
    const token = generateToken(content)
    return { seeded: true, content: `${token}\n${content}` }
  }

  if (format === "json") {
    let obj: unknown
    try {
      obj = JSON.parse(content)
    } catch {
      // Malformed JSON — don't silently rewrite. Skip and let producer/CI catch it.
      return { seeded: false, content }
    }
    if (obj === null || typeof obj !== "object" || Array.isArray(obj)) {
      return { seeded: false, content }
    }
    // Strip any existing (invalid) _canary so the new token actually lands
    // first — otherwise spread order lets obj._canary override it.
    const { _canary: _ignored, ...rest } = obj as Record<string, unknown>
    const token = generateToken(content)
    const stamped = { _canary: token, ...rest }
    const tail = content.endsWith("\n") ? "\n" : ""
    return { seeded: true, content: JSON.stringify(stamped, null, 2) + tail }
  }

  // jsonl
  const token = generateToken(content)
  const canaryRecord = JSON.stringify({ _canary: token, _record_type: "canary" })
  const sep = content.length > 0 && !content.startsWith("\n") ? "\n" : ""
  return { seeded: true, content: canaryRecord + sep + content }
}
