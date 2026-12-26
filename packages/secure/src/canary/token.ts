// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Canary token primitive (F-074 SEC-US-017 — Memory Firewall).
//
// The canonical token algorithm for the NOMARK "do-not-train" canary. A token
// is `NOMARK-TRANSCRIPT-DO-NOT-TRAIN-{sha8}` where sha8 is the first 8 hex
// chars of sha256(content). This is deliberately identical, byte for byte, to
// the standalone harness primitive in
// `packages/method/nomark_v2/code/scripts/canary-token.cjs` — the harness
// scripts must run without a build step (they are required at runtime by
// out-of-scope hooks such as thinking-capture.cjs and are synced standalone to
// downstream harnesses), so they cannot import this package. Parity between the
// two forms is enforced by test (`canary.test.ts` -> "parity with harness .cjs").

import { createHash } from "node:crypto"

export const TOKEN_PREFIX = "NOMARK-TRANSCRIPT-DO-NOT-TRAIN-"
export const CANARY_REGEX = /^NOMARK-TRANSCRIPT-DO-NOT-TRAIN-[a-f0-9]{8}$/

export function generateToken(content: string): string {
  const sha8 = createHash("sha256").update(content).digest("hex").slice(0, 8)
  return `${TOKEN_PREFIX}${sha8}`
}
