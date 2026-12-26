// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// @nomark-ai/secure — Memory Firewall load-time verification (F-074 Phase 3, US-015).

export { verifySurfaces } from "./verify.js";
export { defaultKeyPath, defaultLedgerPath, readLedger } from "./ledger.js";
export { computeHmac, hmacValid, readKey } from "./hmac.js";
export type {
  MemoryLedgerRecord,
  SignedSurfaceId,
  SurfaceStatus,
  SurfaceVerdict,
  VerifyOptions,
  VerifyReport,
} from "./types.js";
