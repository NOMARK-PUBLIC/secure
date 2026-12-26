// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
/**
 * F-074 SEC-US-007 — data-classes taxonomy: schema validation + org override.
 *
 * The classification taxonomy is org-overridable DATA, never code (PRD Decision
 * 5). This module ships the default taxonomy, validates any candidate config
 * against the schema, and merges an org override over the base.
 */
import defaultJson from "../../../patterns/dlp/data-classes.default.json"
import type { DataClass, DataClassesConfig, Sensitivity, ValidationResult } from "./types.js"

const SENSITIVITIES: readonly Sensitivity[] = ["none", "low", "moderate", "high", "critical"]

export const DEFAULT_DATA_CLASSES: DataClassesConfig = defaultJson as unknown as DataClassesConfig

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v)
}

/** Validates a candidate taxonomy against the data-classes schema. */
export function validateDataClasses(input: unknown): ValidationResult {
  const errors: string[] = []
  if (!isRecord(input)) {
    return { ok: false, errors: ["config must be an object"] }
  }
  const { version, classes } = input as { version?: unknown; classes?: unknown }

  if (typeof version !== "number" || !Number.isInteger(version) || version < 1) {
    errors.push("version must be a positive integer")
  }

  if (!Array.isArray(classes)) {
    errors.push("classes must be an array")
  } else if (classes.length === 0) {
    errors.push("classes must be a non-empty array")
  } else {
    const seen = new Set<string>()
    classes.forEach((c, i) => {
      if (!isRecord(c)) {
        errors.push(`classes[${i}] must be an object`)
        return
      }
      const id = (c as { id?: unknown }).id
      if (typeof id !== "string" || id.length === 0) {
        errors.push(`classes[${i}].id must be a non-empty string`)
      } else {
        if (seen.has(id)) errors.push(`duplicate class id: ${id}`)
        seen.add(id)
      }
      const sensitivity = (c as { sensitivity?: unknown }).sensitivity
      if (sensitivity !== undefined && !SENSITIVITIES.includes(sensitivity as Sensitivity)) {
        errors.push(`classes[${i}].sensitivity is not a known level: ${String(sensitivity)}`)
      }
      const label = (c as { label?: unknown }).label
      if (label !== undefined && typeof label !== "string") {
        errors.push(`classes[${i}].label must be a string when present`)
      }
    })
  }

  return { ok: errors.length === 0, errors }
}

/**
 * Merges an org override over a base taxonomy. Classes are keyed by id: an
 * override with an existing id redefines it in place; a new id is appended.
 * The override's version wins.
 */
export function mergeDataClasses(
  base: DataClassesConfig,
  override: DataClassesConfig,
): DataClassesConfig {
  const byId = new Map<string, DataClass>()
  for (const c of base.classes) byId.set(c.id, c)
  for (const c of override.classes) byId.set(c.id, c)
  return { version: override.version, classes: [...byId.values()] }
}
