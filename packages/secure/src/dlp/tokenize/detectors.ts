// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// F-074 SEC-US-010 — PII detector suite for reversible tokenization.
//
// Distinct from packages/secure/src/redact/detectors.ts (which flags SECRETS
// for one-way [REDACTED:<id>] replacement). This suite flags PII for
// REVERSIBLE [PII:<category>:<n>] substitution — see tokenize.ts / vault.ts.

export type PiiDetector = {
  /** stable, snake_case category id — surfaces in the [PII:<category>:n] token */
  readonly category: string
  /** global-flagged regex; the engine re-compiles with /g defensively */
  readonly pattern: RegExp
}

export const PII_DETECTORS: readonly PiiDetector[] = [
  {
    category: "email",
    pattern: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g,
  },
]
