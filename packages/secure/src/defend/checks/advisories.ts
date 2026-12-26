// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Intent: turn an operator-supplied "pnpm audit --json" file into one finding per known
// vulnerable dependency, so the defender reports advisories alongside its own checks.
// Failure Mode: never throws and never writes. No file, a missing file, an oversize file, a
// special file or text that is not pnpm audit JSON returns ran=false with the reason; bad
// input is never clean. More advisories than the limit is a partial look.
// Validation: pnpm exec vitest run src/defend/__tests__/advisories.test.ts passes.
// Trust Boundary: the audit file is untrusted. Every string taken from it is reduced to
// [A-Za-z0-9@/._<>=^~|* -] and 120 characters before it reaches a finding or the patch plan.
// A name or range that reduction changed is marked inexact and never becomes an override,
// because a shortened range selects versions the advisory does not name.
// Invariants: the file is opened once without blocking, its type and size are taken from that
// descriptor, and it is never read past MAX_AUDIT_BYTES; findings carry no remediation, only
// an escalation.

import { readBounded } from "../files.js"
import type { CheckContext, CheckOutcome, Finding, Severity } from "../types.js"

export type ParsedAdvisory = {
  readonly id: string
  readonly module: string
  readonly severity: Severity
  readonly vulnerable: string
  readonly patched: string | null
  /** false when cleaning changed the module name or a range: shown, but never used as an override. */
  readonly exact: boolean
}

/** One read of the audit file: the advisories, or the reason there are none. */
export type AuditRead = { readonly advisories: readonly ParsedAdvisory[] | null; readonly reason: string | null }

export const MAX_AUDIT_BYTES = 16 * 1024 * 1024
/** The file decides how many advisories it holds; it must not decide how large the state grows. */
export const MAX_ADVISORIES = 500

const NO_FIX = "<0.0.0"

function clean(value: string): string {
  return value.replace(/[^A-Za-z0-9@/._<>=^~|* -]/g, "").slice(0, 120)
}

function severity(value: unknown): Severity {
  if (value === "critical" || value === "high") return value
  if (value === "low" || value === "info") return "low"
  return "medium"
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

function parseEntry(entry: unknown): ParsedAdvisory | null {
  if (!isRecord(entry)) return null
  const { module_name, vulnerable_versions, patched_versions, github_advisory_id, id } = entry
  if (typeof module_name !== "string" || typeof vulnerable_versions !== "string") return null
  const rawId = typeof github_advisory_id === "string" ? github_advisory_id : typeof id === "number" || typeof id === "string" ? String(id) : ""
  const cleanId = clean(rawId)
  const module = clean(module_name)
  const vulnerable = clean(vulnerable_versions)
  // An empty range would make the plan's override selector match every version of the module.
  if (cleanId === "" || module === "" || vulnerable === "") return null
  const rawPatched = typeof patched_versions === "string" ? patched_versions : ""
  const patched = clean(rawPatched)
  return {
    id: cleanId,
    module,
    severity: severity(entry["severity"]),
    vulnerable,
    patched: patched === "" || patched === NO_FIX ? null : patched,
    exact: module === module_name && vulnerable === vulnerable_versions && patched === rawPatched
  }
}

export function parseAudit(text: string): readonly ParsedAdvisory[] | null {
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    return null
  }
  if (!isRecord(parsed) || !isRecord(parsed["advisories"])) return null
  const byId = new Map<string, ParsedAdvisory>()
  for (const entry of Object.values(parsed["advisories"])) {
    const advisory = parseEntry(entry)
    if (advisory !== null && !byId.has(advisory.id)) byId.set(advisory.id, advisory)
  }
  return [...byId.values()].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
}

const REFUSED = {
  absent: "audit file not found",
  link: "audit file could not be read",
  special: "audit file is not a regular file",
  large: `audit file exceeds ${MAX_AUDIT_BYTES} bytes`,
  unreadable: "audit file could not be read"
}

export function readAudit(path: string | null): AuditRead {
  if (path === null) return { advisories: null, reason: "no audit file supplied" }
  // The operator named this path, so a link is followed; it is still one open, never a special file, never past the limit.
  const read = readBounded(path, MAX_AUDIT_BYTES, true)
  if ("refused" in read) return { advisories: null, reason: REFUSED[read.refused] }
  const advisories = parseAudit(read.data.toString("utf8"))
  return advisories === null ? { advisories: null, reason: "audit file is not pnpm audit JSON" } : { advisories, reason: null }
}

function escalation(a: ParsedAdvisory): string {
  if (!a.exact) return `the module name or version range of advisory ${a.id} could not be carried exactly, so no override is proposed: read the advisory and choose one by hand`
  return a.patched === null
    ? `no patched version is published; consider removing or replacing ${a.module}`
    : `override ${a.module} to ${a.patched}; see the patch plan`
}

export function checkAdvisories(ctx: CheckContext, audit: AuditRead = readAudit(ctx.advisoriesPath)): CheckOutcome {
  const advisories = audit.advisories
  if (advisories === null) return { check: "advisories", ran: false, findings: [], skipped: audit.reason ?? "audit file could not be read" }

  const anchor = ctx.state.assets.some((a) => a.key === "pnpm-lock.yaml") ? "pnpm-lock.yaml" : "package.json"
  const over = advisories.length - MAX_ADVISORIES
  const findings: Finding[] = advisories.slice(0, MAX_ADVISORIES).map((a) => ({
    check: "advisories",
    rule: `vulnerable-dependency:${a.id}`,
    severity: a.severity,
    asset_keys: [anchor],
    summary: `${a.module} ${a.vulnerable} (${a.id})`,
    remediation: null,
    escalation: escalation(a)
  }))
  if (over <= 0) return { check: "advisories", ran: true, findings, skipped: null }
  return {
    check: "advisories",
    ran: true,
    findings,
    skipped: `partial: ${over} advisory(ies) over the limit of ${MAX_ADVISORIES} were not reported`,
    unjudged: ["vulnerable-dependency"]
  }
}
