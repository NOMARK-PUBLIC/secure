// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Constitutional policy hierarchy types (F-074 SEC-US-009).
//
// The Data Guard flow policy is a boundary x class matrix compiled from a
// hierarchy of levels: constitution -> cloud -> org -> repo -> session. One
// file shape (`.nomark/policy/data-guard.yaml`) at every level. The constitution
// level is a compiled, immutable, CHARTER-derived base shipped in-package.

/** The tighten-only verdict lattice: allow < tokenize < redact < block. */
export type FlowVerdict = "allow" | "tokenize" | "redact" | "block";

/** Hierarchy level names, ordered weakest-authority to strongest-scope. */
export type PolicyLevelName = "constitution" | "cloud" | "org" | "repo" | "session";

/** A boundary x class -> verdict matrix. Boundary and class are open strings
 * (e.g. boundary "vendor:openai", class "pii") — the taxonomy is org-overridable
 * data (US-007/US-008), never hard-coded here. */
export type DataGuardMatrix = Record<string, Record<string, FlowVerdict>>;

/** One level of the hierarchy — the single file shape parsed from data-guard.yaml. */
export type PolicyLevel = {
  readonly version: number;
  readonly level: PolicyLevelName;
  readonly extends?: PolicyLevelName;
  readonly matrix: DataGuardMatrix;
};

/** Which level established each winning cell (for citation + audit). */
export type ProvenanceMatrix = Record<string, Record<string, PolicyLevelName>>;

/** Successful compile output: the merged matrix + per-cell provenance. */
export type CompiledPolicy = {
  readonly levels: readonly PolicyLevelName[];
  readonly matrix: DataGuardMatrix;
  readonly provenance: ProvenanceMatrix;
};

/** A single tighten-only violation surfaced at compile time. */
export type CompileViolation = {
  /** The level that attempted to loosen an inherited floor. */
  readonly level: PolicyLevelName;
  readonly boundary: string;
  readonly class: string;
  /** The looser verdict the violating level tried to set. */
  readonly attempted: FlowVerdict;
  /** The inherited floor it undercut. */
  readonly floor: FlowVerdict;
  /** The level that set the floor being undercut. */
  readonly floorLevel: PolicyLevelName;
};

/** A constitutional invariant — human-readable, CHARTER-anchored. Drives the
 * owner-gate artifact (evidence/constitution-invariants.md). */
export type ConstitutionInvariant = {
  readonly id: string;
  readonly charter_ref: string;
  readonly statement: string;
  /** The matrix cell this invariant compiles to, when it is a flow floor. */
  readonly cell?: { readonly boundary: string; readonly class: string; readonly verdict: FlowVerdict };
};
