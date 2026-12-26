// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// F-074 SEC-US-010 — barrel for the reversible PII tokenization module.
//
// NOT re-exported from packages/secure/src/index.ts (the package's public
// barrel) — that wiring belongs to SEC-US-008. Consumers within this claimed
// path (or tests) import directly from here or from the individual modules.

export { PII_DETECTORS } from "./detectors.js"
export type { PiiDetector } from "./detectors.js"

export { createVault } from "./vault.js"
export type { SessionVault, VaultOptions } from "./vault.js"

export { detokenize, tokenize } from "./tokenize.js"
export type { TokenizeMatch, TokenizeResult } from "./tokenize.js"
