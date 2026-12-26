// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// F-074 SEC-US-008 — flow subtree barrel (the DLP core: boundary x class
// enforcement). Re-exported from the package root by src/index.ts.

export { AI_LOOP_BOUNDARIES, FLOW_BOUNDARIES, vendor } from "./boundaries.js";
export type { FlowBoundary } from "./boundaries.js";

export { defaultFlowPolicy, enforceFlow, resolveFlowVerdict } from "./enforce.js";
export type {
  EnforceFlowOptions,
  FlowAction,
  FlowClassDecision,
  FlowEnforcementResult,
} from "./enforce.js";
