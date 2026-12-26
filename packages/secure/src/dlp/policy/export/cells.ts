// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Shared, deterministic cell ordering for the exporters.

import type { CompiledPolicy, FlowVerdict } from "../types.js";

export type Cell = { readonly boundary: string; readonly class: string; readonly verdict: FlowVerdict };

/** Sorted (boundary, then class) list of non-allow cells — `allow` is the
 * exporter default and needs no explicit rule. Deterministic across calls. */
export function orderedCells(compiled: CompiledPolicy): Cell[] {
  const cells: Cell[] = [];
  for (const boundary of Object.keys(compiled.matrix).sort()) {
    const row = compiled.matrix[boundary];
    if (row === undefined) continue;
    for (const cls of Object.keys(row).sort()) {
      const verdict = row[cls];
      if (verdict === undefined || verdict === "allow") continue;
      cells.push({ boundary, class: cls, verdict });
    }
  }
  return cells;
}

/** `constitution -> repo` provenance-source line shared by both exporters. */
export function sourceLine(compiled: CompiledPolicy): string {
  return compiled.levels.join(" -> ");
}
