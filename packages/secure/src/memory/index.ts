// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Public surface of the memory-integrity ledger (SEC-US-014 — Memory Firewall).

export { canonicalize, GENESIS_HASH, hmacSha256Hex, recordBodyHash, sha256Hex } from "./crypto.js"
export {
  KEY_FILENAME,
  loadOrCreateMemoryKey,
  memoryKeyPath,
  PRIVATE_DIR,
  readMemoryKey,
} from "./key.js"
export type { LoadKeyOptions } from "./key.js"
export {
  buildMemoryRecord,
  LEDGER_FILENAME,
  MemoryLedgerIntegrityError,
  memoryLedgerPath,
  readMemoryLedger,
  recordMemoryWrite,
  verifyMemoryChain,
} from "./ledger.js"
export { attestMemory, verifyMemory } from "./attest.js"
export type { AttestOptions } from "./attest.js"
export {
  listSurfaceFiles,
  MEE_LEDGER_PATH,
  SIGNED_SURFACES,
} from "./surfaces.js"
export type { SurfaceKind, SurfaceSpec } from "./surfaces.js"
export type {
  MemoryLedgerRecord,
  MemorySurface,
  MemoryVerifyReport,
  MemoryWriteInput,
  SurfaceVerifyResult,
} from "./types.js"
