// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Sync-boundary verification (SEC-US-018) — barrel export.
// Not yet wired into the package root (src/index.ts) — owned by another
// wave unit's claimed paths; consumers import from "@nomark-ai/secure/sync"
// once the package's exports map grows that entry, or directly from this
// module's built output in the interim.

export { ATTRIBUTION_FILE, buildAttribution, computeKeyId, sha256Hex, stampAttribution } from "./attribution.js"
export { verifyAttribution, verifyPortfolio } from "./verify.js"
export type { SyncAttribution, SyncVerifyResult } from "./types.js"
