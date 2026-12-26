// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// The compiled, immutable constitution base level (F-074 SEC-US-009).
//
// This is CHARTER expressed as machine-enforceable data-flow policy — the same
// governing document applied at every level and scale. It ships in-package,
// cannot be overridden at any level, and is the floor every other level extends
// upward from. The invariant set below is owner-gated before ship
// (see evidence/constitution-invariants.md).

import type { ConstitutionInvariant, DataGuardMatrix, PolicyLevel } from "./types.js";

/**
 * The CHARTER-derived invariant set. Each is human-readable, carries a CHARTER
 * article reference, and (when it is a flow floor) compiles to a matrix cell.
 * This array is the single source of truth for both the compiled constitution
 * matrix and the owner-gate artifact.
 */
export const CONSTITUTION_INVARIANTS: readonly ConstitutionInvariant[] = [
  {
    id: "no-pii-to-external-vendors",
    charter_ref: "Article II (integrity) + Article XII (external-action authorization)",
    statement:
      "PII must not flow to an external model vendor without an owner grant; the base floor blocks it.",
    cell: { boundary: "vendor:external", class: "pii", verdict: "block" },
  },
  {
    id: "no-phi-to-external-vendors",
    charter_ref: "Article II",
    statement: "Protected health information must not flow to an external model vendor.",
    cell: { boundary: "vendor:external", class: "phi", verdict: "block" },
  },
  {
    id: "no-pci-to-external-vendors",
    charter_ref: "Article II",
    statement: "Payment-card data must not flow to an external model vendor.",
    cell: { boundary: "vendor:external", class: "pci", verdict: "block" },
  },
  {
    id: "no-restricted-to-external-vendors",
    charter_ref: "Article II",
    statement: "Restricted-class data must not flow to an external model vendor.",
    cell: { boundary: "vendor:external", class: "restricted", verdict: "block" },
  },
  {
    id: "confidential-redacted-in-transcripts",
    charter_ref: "Article II (no false completion / auditable records)",
    statement: "Confidential data must be at least redacted before it enters a transcript.",
    cell: { boundary: "transcript", class: "confidential", verdict: "redact" },
  },
  {
    id: "restricted-redacted-in-transcripts",
    charter_ref: "Article II",
    statement: "Restricted data must be at least redacted before it enters a transcript.",
    cell: { boundary: "transcript", class: "restricted", verdict: "redact" },
  },
  {
    id: "restricted-redacted-on-portfolio-sync",
    charter_ref: "Article XI (social contract) + Article II",
    statement:
      "Restricted data must be at least redacted before it crosses the portfolio-sync boundary.",
    cell: { boundary: "portfolio-sync", class: "restricted", verdict: "redact" },
  },
  {
    id: "audit-trail-mandatory",
    charter_ref: "Article VIII (Audit Obligation)",
    statement:
      "Every classification decision and enforcement action emits a content-free audit event; audit cannot be disabled at any level.",
  },
  {
    id: "tighten-only-lattice",
    charter_ref: "Article II (integrity floor is never weakened)",
    statement:
      "Sub-constitution verdicts may only raise a cell (allow < tokenize < redact < block); loosening fails compilation.",
  },
  {
    id: "constitution-immutable",
    charter_ref: "Article I (Hierarchy) + Article II (Immutable Principles)",
    statement:
      "The constitution base ships in-package and cannot be overridden, disabled, or lowered by any downstream level.",
  },
];

function matrixFromInvariants(invariants: readonly ConstitutionInvariant[]): DataGuardMatrix {
  const matrix: DataGuardMatrix = {};
  for (const inv of invariants) {
    if (!inv.cell) continue;
    (matrix[inv.cell.boundary] ??= {})[inv.cell.class] = inv.cell.verdict;
  }
  return matrix;
}

function deepFreeze<T>(value: T): T {
  if (value && typeof value === "object") {
    for (const v of Object.values(value)) deepFreeze(v);
    Object.freeze(value);
  }
  return value;
}

/** The compiled immutable constitution level — deep-frozen at module load. */
export const CONSTITUTION: PolicyLevel = deepFreeze({
  version: 1,
  level: "constitution",
  matrix: matrixFromInvariants(CONSTITUTION_INVARIANTS),
});
