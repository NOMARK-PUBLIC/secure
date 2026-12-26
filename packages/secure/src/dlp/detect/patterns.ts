// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
/**
 * F-074 SEC-US-007 — default pattern-library loader.
 *
 * Compiles the versioned data file into class-tagged rules. Named `validate`
 * guards (currently `luhn`) suppress structural false positives — e.g. a
 * 16-digit run that fails the Luhn checksum is not a payment card.
 */
import patternsJson from "../../../patterns/dlp/dlp-patterns.json"

type ValidatorName = "luhn" | "luhn-card"

type RawRule = {
  id: string
  class: string
  regex: string
  flags?: string
  validate?: ValidatorName
}

type RawPatterns = {
  version: number
  rules: RawRule[]
}

export type CompiledDlpRule = {
  readonly id: string
  readonly class: string
  readonly regex: RegExp
  readonly validate?: (match: string) => boolean
}

/** Luhn (mod-10) checksum over the digits of a candidate PAN. */
export function luhnValid(match: string): boolean {
  const digits = match.replace(/\D/g, "")
  if (digits.length < 13 || digits.length > 19) return false
  let sum = 0
  let double = false
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48
    if (double) {
      d *= 2
      if (d > 9) d -= 9
    }
    sum += d
    double = !double
  }
  return sum % 10 === 0
}

// Luhn plus epoch suppression: a 13-digit value in [1e12, 3e12) is an
// epoch-millisecond timestamp (2001–2065), never a PAN — no card range
// (IIN 1xx/2xx) issues 13-digit numbers. Dogfood FP class from run
// 20260719-f074p2: session-id timestamps that happen to pass Luhn.
export function luhnCardValid(match: string): boolean {
  if (!luhnValid(match)) return false
  const digits = match.replace(/\D/g, "")
  if (digits.length === 13) {
    const value = Number(digits)
    if (value >= 1e12 && value < 3e12) return false
  }
  return true
}

const VALIDATORS: Record<ValidatorName, (m: string) => boolean> = {
  luhn: luhnValid,
  "luhn-card": luhnCardValid,
}

let _compiled: { version: number; rules: CompiledDlpRule[] } | null = null

export function loadDlpPatterns(): { version: number; rules: CompiledDlpRule[] } {
  if (_compiled) return _compiled
  const data = patternsJson as unknown as RawPatterns
  const rules: CompiledDlpRule[] = (data.rules || []).map((r) => {
    const flags = r.flags && r.flags.includes("g") ? r.flags : `${r.flags ?? ""}g`
    return {
      id: r.id,
      class: r.class,
      regex: new RegExp(r.regex, flags),
      validate: r.validate ? VALIDATORS[r.validate] : undefined,
    }
  })
  _compiled = { version: data.version, rules }
  return _compiled
}

/** Unique data classes emitted by the default library, sorted for stability. */
export function patternClasses(): string[] {
  const set = new Set(loadDlpPatterns().rules.map((r) => r.class))
  return [...set].sort()
}
