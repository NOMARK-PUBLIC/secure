// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// The unified policy engine (F-074 SEC-US-009).
//
// ONE engine, no dual systems. The Data Guard flow matrix and the P1 tool-call
// policy are two dimensions of the same engine: the flow dimension reads the
// compiled constitutional matrix; the tool dimension is the P1 secure-policy.json
// boundary, evaluated by the *same* P1 implementation (imported, not
// re-implemented — there is no second tool-call policy system).

import { evaluatePolicy } from "../../policy/evaluate.js";
import type {
  PolicyResult,
  SecurePolicyFile,
  SettingsDenyList,
  ToolCallContext,
} from "../../policy/types.js";
import type { CompiledPolicy, FlowVerdict } from "./types.js";

export type UnifiedPolicy = {
  readonly flow: CompiledPolicy;
  readonly tool: { readonly policy: SecurePolicyFile; readonly denyFloor: SettingsDenyList };
};

export type FlowRequest = { readonly kind: "flow"; readonly boundary: string; readonly class: string };
export type ToolRequest = { readonly kind: "tool"; readonly ctx: ToolCallContext };
export type UnifiedRequest = FlowRequest | ToolRequest;

export type FlowVerdictResult = {
  readonly dimension: "flow";
  readonly boundary: string;
  readonly class: string;
  readonly verdict: FlowVerdict;
  readonly source: "compiled-matrix" | "default-allow";
};

export type ToolVerdictResult = { readonly dimension: "tool" } & PolicyResult;

export type UnifiedVerdict = FlowVerdictResult | ToolVerdictResult;

/** Packages a compiled flow matrix and the P1 tool-call inputs into one policy. */
export function makeUnifiedPolicy(
  flow: CompiledPolicy,
  toolPolicy: SecurePolicyFile,
  denyFloor: SettingsDenyList,
): UnifiedPolicy {
  return { flow, tool: { policy: toolPolicy, denyFloor } };
}

function evaluateFlow(policy: UnifiedPolicy, req: FlowRequest): FlowVerdictResult {
  const cell = policy.flow.matrix[req.boundary]?.[req.class];
  return cell !== undefined
    ? { dimension: "flow", boundary: req.boundary, class: req.class, verdict: cell, source: "compiled-matrix" }
    : { dimension: "flow", boundary: req.boundary, class: req.class, verdict: "allow", source: "default-allow" };
}

/** The single evaluation entry point across both policy dimensions. */
export function evaluate(policy: UnifiedPolicy, req: UnifiedRequest): UnifiedVerdict {
  if (req.kind === "flow") return evaluateFlow(policy, req);
  const result = evaluatePolicy(req.ctx, policy.tool.policy, policy.tool.denyFloor);
  return { dimension: "tool", ...result };
}
