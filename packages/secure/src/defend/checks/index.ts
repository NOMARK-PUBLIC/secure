// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// One door to the assessment checks. A check that throws did not look, and says so.

import type { CheckContext, CheckId, CheckOutcome } from "../types.js"
import { checkAdvisories } from "./advisories.js"
import type { AuditRead } from "./advisories.js"
import { checkKeyHygiene } from "./key-hygiene.js"
import { checkLedgerIntegrity } from "./ledger-integrity.js"
import { checkSecretExposure } from "./secret-exposure.js"

export type CheckDeps = {
  readonly platform: string
  readonly env: Readonly<Record<string, string | undefined>>
  /** The audit file as already read by the caller, so it is not read a second time. */
  readonly audit?: AuditRead
}

function dispatch(id: CheckId, ctx: CheckContext, deps: CheckDeps): CheckOutcome {
  switch (id) {
    case "key-hygiene":
      return checkKeyHygiene(ctx, deps.platform)
    case "ledger-integrity":
      return checkLedgerIntegrity(ctx, deps.env)
    case "secret-exposure":
      return checkSecretExposure(ctx)
    case "advisories":
      return checkAdvisories(ctx, deps.audit)
  }
}

export function runCheck(
  id: CheckId,
  ctx: CheckContext,
  deps: CheckDeps = { platform: process.platform, env: process.env },
): CheckOutcome {
  try {
    return dispatch(id, ctx, deps)
  } catch (err) {
    return { check: id, ran: false, findings: [], skipped: `internal error: ${err instanceof Error ? err.name : "unknown"}` }
  }
}
