// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Public surface of the attestable verdict chain (lite) — SEC-US-012.
// Deep-import from this path (../dlp/attest/index.js) until SEC-US-008
// wires the top-level dlp export.

export { GENESIS_HASH, canonicalize, recordHash, sha256Hex, spanHash } from "./hash.js";
export { LedgerIntegrityError, emitVerdictEvent, verifyChain } from "./chain.js";
export { emitAndPersist, readLedger, verifyLedgerFile } from "./store.js";
export type { DlpVerdict, VerdictChainRecord, VerdictEventInput } from "./types.js";
