// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
/**
 * F-074 SEC-US-007 — data classification detector contract.
 *
 * Detection is a PLUGIN contract; the pattern-library engine is the default,
 * not the moat (the constitutional flow-policy layer is the product — PRD
 * Component 5). Any detector that would send content off-box declares its own
 * `boundary`; the same policy that governs data classes governs that boundary,
 * so no detector can exfiltrate what the policy protects (recursive property).
 */

/** Boundary gate: true = this boundary is permitted by the active policy. */
export type BoundaryGate = (boundary: string) => boolean

export type DetectContext = {
  /** provenance of the text, mirrors classify()'s `source` cue */
  readonly source?: string
  /**
   * Opt-in boundary enforcement. When supplied, a detector MUST consult it with
   * its own `boundary` before doing any off-box work; a `false` return blocks
   * the detector and no content may leave the process.
   */
  readonly isBoundaryAllowed?: BoundaryGate
}

/**
 * A single detection. Positions are returned (a downstream tokenizer/redactor
 * needs them) but the plaintext value never is — only a content-free sha256
 * `span_hash`, matching the attestable content-free event contract (PRD FR-8).
 */
export type DetectionMatch = {
  /** data class id declared in data-classes.json (e.g. "pii", "pci") */
  readonly class: string
  /** id of the detector that produced this match */
  readonly detector: string
  readonly start: number
  readonly end: number
  /** sha256 of the matched span — content-free */
  readonly span_hash: string
}

export type DetectionResult = {
  readonly detector: string
  readonly version: string
  /** declared boundary of the producing detector */
  readonly boundary: string
  /** true when a boundary policy prevented the detector from running */
  readonly blocked: boolean
  readonly matches: readonly DetectionMatch[]
  /** set only when a fail-safe path swallowed an internal error */
  readonly error?: string
}

/** The stable detector plugin contract: { id, version, classes, detect }. */
export type Detector = {
  /** stable detector id — surfaces in every match + attestation event */
  readonly id: string
  /** pattern-library / adapter version — versioned data, updatable w/o code */
  readonly version: string
  /** data classes this detector can emit */
  readonly classes: readonly string[]
  /** where this detector processes content: "local" | "vendor:<name>" */
  readonly boundary: string
  detect(text: string, ctx?: DetectContext): DetectionResult
}

/** Sensitivity lattice for data classes (none < low < moderate < high < critical). */
export type Sensitivity = "none" | "low" | "moderate" | "high" | "critical"

export type DataClass = {
  readonly id: string
  readonly label?: string
  readonly sensitivity?: Sensitivity
}

/** Org-overridable classification taxonomy (declared, not coded). */
export type DataClassesConfig = {
  readonly version: number
  readonly classes: readonly DataClass[]
}

export type ValidationResult = {
  readonly ok: boolean
  readonly errors: readonly string[]
}
