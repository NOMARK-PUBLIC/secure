// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// The tighten-only verdict lattice — the Article II data-flow semantics.
// A child level may raise an inherited verdict, never lower it.

import type { FlowVerdict } from "./types.js";

export const FLOW_LATTICE: readonly FlowVerdict[] = ["allow", "tokenize", "redact", "block"];

/** Numeric rank in the lattice; higher == tighter. */
export function rank(verdict: FlowVerdict): number {
  return FLOW_LATTICE.indexOf(verdict);
}

/** True when `verdict` is a member of the lattice. */
export function isFlowVerdict(value: unknown): value is FlowVerdict {
  return typeof value === "string" && (FLOW_LATTICE as readonly string[]).includes(value);
}

/** The tighter (higher-ranked) of two verdicts — the per-cell merge operator. */
export function maxVerdict(a: FlowVerdict, b: FlowVerdict): FlowVerdict {
  return rank(a) >= rank(b) ? a : b;
}

/** True when `child` is at least as tight as `parent` (a legal tightening). */
export function isTighter(child: FlowVerdict, parent: FlowVerdict): boolean {
  return rank(child) >= rank(parent);
}
