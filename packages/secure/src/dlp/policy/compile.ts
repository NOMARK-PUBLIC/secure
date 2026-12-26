// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// The compiler: merge the level hierarchy into one matrix with per-cell max(),
// enforcing the tighten-only lattice at COMPILE time. A level that tries to
// loosen an inherited floor fails compilation with a violating-level citation.

import { CONSTITUTION } from "./constitution.js";
import { FLOW_LATTICE, maxVerdict, rank } from "./lattice.js";
import type {
  CompiledPolicy,
  CompileViolation,
  DataGuardMatrix,
  FlowVerdict,
  PolicyLevel,
  PolicyLevelName,
  ProvenanceMatrix,
} from "./types.js";

/** Hierarchy order, strongest floor first. */
const LEVEL_ORDER: readonly PolicyLevelName[] = ["constitution", "cloud", "org", "repo", "session"];

const VENDOR_EXTERNAL = "vendor:external";

export class PolicyCompileError extends Error {
  readonly violations: readonly CompileViolation[];
  constructor(violations: readonly CompileViolation[]) {
    super(PolicyCompileError.format(violations));
    this.name = "PolicyCompileError";
    this.violations = violations;
  }
  private static format(violations: readonly CompileViolation[]): string {
    const lines = violations.map(
      (v) =>
        `  - level "${v.level}" attempts to loosen [boundary=${v.boundary}, class=${v.class}] ` +
        `from "${v.floor}" (set by "${v.floorLevel}") to "${v.attempted}"`,
    );
    return (
      `policy compile failed: tighten-only lattice (${FLOW_LATTICE.join(" < ")}) forbids ` +
      `lowering an inherited verdict.\n${lines.join("\n")}`
    );
  }
}

/**
 * The floor in effect for a cell before `level` applies: the accumulated cell
 * value, plus the constitutional `vendor:external` floor for any concrete
 * `vendor:*` boundary (the constitution governs every external vendor, so a
 * per-vendor policy cannot undercut it). Returns the highest-ranked candidate
 * and the level that set it.
 */
function resolveFloor(
  matrix: DataGuardMatrix,
  provenance: ProvenanceMatrix,
  boundary: string,
  cls: string,
): { verdict: FlowVerdict; level: PolicyLevelName } | null {
  const candidates: Array<{ verdict: FlowVerdict; level: PolicyLevelName }> = [];
  const exact = matrix[boundary]?.[cls];
  const exactLevel = provenance[boundary]?.[cls];
  if (exact !== undefined && exactLevel !== undefined) {
    candidates.push({ verdict: exact, level: exactLevel });
  }
  if (boundary.startsWith("vendor:") && boundary !== VENDOR_EXTERNAL) {
    const vf = CONSTITUTION.matrix[VENDOR_EXTERNAL]?.[cls];
    if (vf !== undefined) candidates.push({ verdict: vf, level: "constitution" });
  }
  if (candidates.length === 0) return null;
  return candidates.reduce((a, b) => (rank(b.verdict) > rank(a.verdict) ? b : a));
}

function orderLevels(levels: readonly PolicyLevel[]): PolicyLevel[] {
  return [...levels].sort((a, b) => LEVEL_ORDER.indexOf(a.level) - LEVEL_ORDER.indexOf(b.level));
}

/**
 * Compiles a set of hierarchy levels (constitution -> cloud -> org -> repo ->
 * session) into one matrix. Throws PolicyCompileError on any tighten-only
 * violation, collecting every violation for a complete citation.
 */
export function compilePolicy(levels: readonly PolicyLevel[]): CompiledPolicy {
  const ordered = orderLevels(levels);
  const matrix: DataGuardMatrix = {};
  const provenance: ProvenanceMatrix = {};
  const violations: CompileViolation[] = [];

  for (const level of ordered) {
    for (const [boundary, cells] of Object.entries(level.matrix)) {
      for (const [cls, verdict] of Object.entries(cells)) {
        const priorExact = matrix[boundary]?.[cls];
        const priorExactLevel = provenance[boundary]?.[cls];
        const floor = resolveFloor(matrix, provenance, boundary, cls);
        if (floor !== null && rank(verdict) < rank(floor.verdict)) {
          violations.push({
            level: level.level,
            boundary,
            class: cls,
            attempted: verdict,
            floor: floor.verdict,
            floorLevel: floor.level,
          });
          continue; // do not apply a loosening write
        }
        const effective = floor !== null ? maxVerdict(floor.verdict, verdict) : verdict;
        (matrix[boundary] ??= {})[cls] = effective;
        // Provenance = the level that owns the current exact value. When this level
        // explicitly writes/raises the cell it takes ownership; a tie with an
        // already-written exact cell keeps the earlier writer. The constitutional
        // vendor floor never claims an exact cell a real level declared.
        const keepsPrior =
          priorExact !== undefined && priorExactLevel !== undefined && rank(priorExact) >= rank(effective);
        (provenance[boundary] ??= {})[cls] = keepsPrior ? priorExactLevel : level.level;
      }
    }
  }

  if (violations.length > 0) throw new PolicyCompileError(violations);

  return { levels: ordered.map((l) => l.level), matrix, provenance };
}
