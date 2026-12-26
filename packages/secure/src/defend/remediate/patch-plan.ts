// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Intent: propose pnpm overrides that would lift each vulnerable dependency to its patched
// range, as a plan the owner applies; the defender never edits the estate's manifests.
// An audit that was read and lists nothing removes the plan an earlier audit left.
// Failure Mode: a write error propagates to the caller after the temp file is removed; the
// previous plan, if any, is left intact because the new one lands by rename. A removal that
// fails for any reason but the plan being absent throws DefendFileError.
// Validation: pnpm exec vitest run src/defend/__tests__/advisories.test.ts passes, including
// the check that package.json is byte-identical after writePatchPlan.
// Trust Boundary: entries come from parseAudit, which has already cleaned every string and
// marks any it had to change; those are listed without an override. The file is written and
// removed through files.ts's checks, so a link at a defender directory component is refused
// and a link at the plan is replaced or removed, never followed.
// Invariants: writes or removes only <root>/.nomark/private/defend/patch-plan.json (dir 0700,
// file 0600); never package.json, a lockfile or pnpm-workspace.yaml.

import { unlinkSync } from "node:fs"
import { join } from "node:path"
import type { ParsedAdvisory } from "../checks/advisories.js"
import { DefendFileError, checkDefendDir, ensureDefendDir, writeOwn } from "../files.js"
import { DEFEND_DIR, PATCH_PLAN_FILENAME } from "../types.js"
import type { Severity } from "../types.js"

export type PatchPlanEntry = {
  readonly advisory: string
  readonly module: string
  readonly severity: Severity
  readonly vulnerable: string
  readonly patched: string | null
  readonly override: { readonly selector: string; readonly to: string } | null
}

export type PatchPlan = {
  readonly version: 1
  readonly generated: string
  readonly entries: readonly PatchPlanEntry[]
  readonly note: string
}

const NOTE =
  "This plan is a proposal and nothing was changed; to apply it, add each override to the workspace's pnpm overrides and reinstall."

export function buildPatchPlan(advisories: readonly ParsedAdvisory[], now: Date): PatchPlan {
  return {
    version: 1,
    generated: now.toISOString(),
    entries: advisories.map((a) => ({
      advisory: a.id,
      module: a.module,
      severity: a.severity,
      vulnerable: a.vulnerable,
      patched: a.patched,
      // An inexact name or range would select versions the advisory does not name.
      override: a.patched === null || !a.exact ? null : { selector: `${a.module}@${a.vulnerable}`, to: a.patched }
    })),
    note: NOTE
  }
}

export function writePatchPlan(root: string, plan: PatchPlan): string {
  writeOwn(ensureDefendDir(root), PATCH_PLAN_FILENAME, JSON.stringify(plan, null, 2) + "\n")
  return `${DEFEND_DIR}/${PATCH_PLAN_FILENAME}`
}

/** Removes the plan an earlier audit left. Returns false when there was none. */
export function removePatchPlan(root: string): boolean {
  checkDefendDir(root)
  try {
    unlinkSync(join(root, ...DEFEND_DIR.split("/"), PATCH_PLAN_FILENAME))
    return true
  } catch (e) {
    const code = e instanceof Error && "code" in e && typeof e.code === "string" ? e.code : undefined
    if (code === "ENOENT") return false
    throw new DefendFileError(`${PATCH_PLAN_FILENAME} cannot be removed from the defender directory${code === undefined ? "" : ` (${code})`}`, code)
  }
}
