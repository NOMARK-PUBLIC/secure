// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// F-074 SEC-US-008 — canonical AI-loop flow boundaries.
//
// Classic DLP guards network + endpoint egress; the AI loop has different
// boundaries (PRD §Problem). These are the enforcement points the flow matrix
// evaluates a data class against. Boundary ids are open strings in the policy
// matrix (org-overridable, never hard-coded there) — these constants are the
// stable canonical names the harness enforcement points use, matching the
// CHARTER-derived constitution's cell keys (transcript, portfolio-sync,
// vendor:external).

export const FLOW_BOUNDARIES = {
  /** What may enter the model's context window. */
  MODEL_CONTEXT: "model-context",
  /** What may persist to session memory. */
  MEMORY: "memory",
  /** What may land in a transcript / session log. */
  TRANSCRIPT: "transcript",
  /** What may cross a relay / continuation-brief boundary. */
  RELAY: "relay",
  /** What may cross the portfolio-sync (graph-portfolio-sync) boundary. */
  PORTFOLIO_SYNC: "portfolio-sync",
  /** What may flow to an external tool call. */
  EXTERNAL_TOOL: "external-tool",
  /** The constitutional catch-all for any external model vendor. */
  VENDOR_EXTERNAL: "vendor:external",
} as const;

export type FlowBoundary = (typeof FLOW_BOUNDARIES)[keyof typeof FLOW_BOUNDARIES] | string;

/** The per-vendor model boundary id for a concrete vendor (e.g. vendor("openai")). */
export function vendor(name: string): string {
  return `vendor:${name}`;
}

/** The full canonical boundary set — every AI-loop boundary the matrix governs. */
export const AI_LOOP_BOUNDARIES: readonly string[] = [
  FLOW_BOUNDARIES.MODEL_CONTEXT,
  FLOW_BOUNDARIES.MEMORY,
  FLOW_BOUNDARIES.TRANSCRIPT,
  FLOW_BOUNDARIES.RELAY,
  FLOW_BOUNDARIES.PORTFOLIO_SYNC,
  FLOW_BOUNDARIES.EXTERNAL_TOOL,
  FLOW_BOUNDARIES.VENDOR_EXTERNAL,
];
