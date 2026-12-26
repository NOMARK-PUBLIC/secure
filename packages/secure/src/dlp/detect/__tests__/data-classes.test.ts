// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// F-074 SEC-US-007 — data-classes.json schema validation + org override.

import { describe, expect, it } from "vitest"
import {
  DEFAULT_DATA_CLASSES,
  mergeDataClasses,
  validateDataClasses,
} from "../data-classes"
import { defaultEngine } from "../default-engine"

describe("data-classes schema validation", () => {
  it("the shipped default taxonomy is valid", () => {
    const r = validateDataClasses(DEFAULT_DATA_CLASSES)
    expect(r.ok).toBe(true)
    expect(r.errors).toEqual([])
  })

  it("every class emitted by the default engine is declared in the taxonomy", () => {
    const declared = new Set(DEFAULT_DATA_CLASSES.classes.map((c) => c.id))
    for (const cls of defaultEngine.classes) {
      expect(declared.has(cls)).toBe(true)
    }
  })

  it("rejects a non-integer / non-positive version", () => {
    expect(validateDataClasses({ version: 0, classes: [{ id: "pii" }] }).ok).toBe(false)
    expect(validateDataClasses({ version: 1.5, classes: [{ id: "pii" }] }).ok).toBe(false)
  })

  it("rejects an empty class list", () => {
    const r = validateDataClasses({ version: 1, classes: [] })
    expect(r.ok).toBe(false)
    expect(r.errors.join(" ")).toMatch(/classes/)
  })

  it("rejects duplicate class ids", () => {
    const r = validateDataClasses({
      version: 1,
      classes: [{ id: "pii" }, { id: "pii" }],
    })
    expect(r.ok).toBe(false)
    expect(r.errors.join(" ")).toMatch(/duplicate/i)
  })

  it("rejects an empty or non-string class id", () => {
    expect(validateDataClasses({ version: 1, classes: [{ id: "" }] }).ok).toBe(false)
    expect(validateDataClasses({ version: 1, classes: [{ id: 42 }] }).ok).toBe(false)
  })

  it("rejects an unknown sensitivity level", () => {
    const r = validateDataClasses({
      version: 1,
      classes: [{ id: "pii", sensitivity: "ultra" }],
    })
    expect(r.ok).toBe(false)
    expect(r.errors.join(" ")).toMatch(/sensitivity/i)
  })

  it("rejects a non-object input", () => {
    expect(validateDataClasses(null).ok).toBe(false)
    expect(validateDataClasses("nope").ok).toBe(false)
  })
})

describe("org override (data, never code)", () => {
  it("merges a custom class into the base taxonomy", () => {
    const merged = mergeDataClasses(DEFAULT_DATA_CLASSES, {
      version: 2,
      classes: [{ id: "project-atlas", sensitivity: "high", label: "Project Atlas" }],
    })
    expect(validateDataClasses(merged).ok).toBe(true)
    expect(merged.version).toBe(2)
    const ids = merged.classes.map((c) => c.id)
    expect(ids).toContain("project-atlas")
    // base classes are preserved
    expect(ids).toContain("pii")
    expect(ids).toContain("pci")
  })

  it("an override redefines an existing class in place (no duplicate)", () => {
    const merged = mergeDataClasses(DEFAULT_DATA_CLASSES, {
      version: 3,
      classes: [{ id: "internal", sensitivity: "moderate", label: "Internal (org)" }],
    })
    const internal = merged.classes.filter((c) => c.id === "internal")
    expect(internal.length).toBe(1)
    expect(internal[0]!.label).toBe("Internal (org)")
    expect(internal[0]!.sensitivity).toBe("moderate")
  })
})
