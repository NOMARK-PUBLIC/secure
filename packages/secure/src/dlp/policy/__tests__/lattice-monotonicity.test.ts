// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Property test for the tighten-only verdict lattice.
//
// lattice.test.ts checks hand-picked examples. This file checks the algebraic
// invariants the rest of the policy engine leans on — the ones lattice.ts only
// asserts in a comment — over EVERY pair and EVERY triple of FLOW_LATTICE.
//
// The lattice has four members, so exhaustive enumeration (16 pairs, 64 triples)
// is a proof rather than a sample, and needs no property-testing dependency.
// If FLOW_LATTICE ever grows, the enumeration grows with it.

import { describe, expect, it } from "vitest";
import { FLOW_LATTICE, isTighter, maxVerdict, rank } from "../lattice.js";
import type { FlowVerdict } from "../types.js";

type Pair = readonly [FlowVerdict, FlowVerdict];
type Triple = readonly [FlowVerdict, FlowVerdict, FlowVerdict];

const PAIRS: readonly Pair[] = FLOW_LATTICE.flatMap((a) => FLOW_LATTICE.map((b): Pair => [a, b]));

const TRIPLES: readonly Triple[] = FLOW_LATTICE.flatMap((a) =>
  FLOW_LATTICE.flatMap((b) => FLOW_LATTICE.map((c): Triple => [a, b, c])),
);

/** Every pair/triple that fails `holds`, labelled for the failure message. */
function counterexamples<T extends readonly FlowVerdict[]>(
  cases: readonly T[],
  holds: (tuple: T) => boolean,
): string[] {
  return cases.filter((tuple) => !holds(tuple)).map((tuple) => tuple.join(","));
}

describe("flow verdict lattice — algebraic invariants", () => {
  it("enumerates the whole space", () => {
    expect(FLOW_LATTICE.length).toBeGreaterThan(1);
    expect(PAIRS).toHaveLength(FLOW_LATTICE.length ** 2);
    expect(TRIPLES).toHaveLength(FLOW_LATTICE.length ** 3);
  });

  it("rank is a total order: distinct ranks, and trichotomy over every pair", () => {
    const ranks = FLOW_LATTICE.map(rank);
    expect(new Set(ranks).size).toBe(FLOW_LATTICE.length);
    expect(ranks).toEqual([...ranks].sort((a, b) => a - b));

    expect(
      counterexamples(PAIRS, ([a, b]) => {
        const outcomes = [rank(a) < rank(b), rank(a) === rank(b), rank(a) > rank(b)];
        const exactlyOne = outcomes.filter(Boolean).length === 1;
        return exactlyOne && (rank(a) === rank(b)) === (a === b);
      }),
    ).toEqual([]);
  });

  it("maxVerdict is idempotent", () => {
    expect(counterexamples(FLOW_LATTICE.map((a): Pair => [a, a]), ([a]) => maxVerdict(a, a) === a)).toEqual([]);
  });

  it("maxVerdict is commutative", () => {
    expect(counterexamples(PAIRS, ([a, b]) => maxVerdict(a, b) === maxVerdict(b, a))).toEqual([]);
  });

  it("maxVerdict is associative", () => {
    expect(
      counterexamples(
        TRIPLES,
        ([a, b, c]) => maxVerdict(maxVerdict(a, b), c) === maxVerdict(a, maxVerdict(b, c)),
      ),
    ).toEqual([]);
  });

  it("maxVerdict never loosens: the result isTighter than both inputs", () => {
    expect(
      counterexamples(PAIRS, ([a, b]) => {
        const merged = maxVerdict(a, b);
        return isTighter(merged, a) && isTighter(merged, b);
      }),
    ).toEqual([]);
  });

  it("maxVerdict is a least upper bound: it returns one of its inputs", () => {
    expect(
      counterexamples(PAIRS, ([a, b]) => {
        const merged = maxVerdict(a, b);
        return merged === a || merged === b;
      }),
    ).toEqual([]);
  });

  it("isTighter is reflexive", () => {
    expect(counterexamples(FLOW_LATTICE.map((a): Pair => [a, a]), ([a]) => isTighter(a, a))).toEqual([]);
  });

  it("isTighter is transitive", () => {
    expect(
      counterexamples(
        TRIPLES,
        ([a, b, c]) => !(isTighter(a, b) && isTighter(b, c)) || isTighter(a, c),
      ),
    ).toEqual([]);
  });

  it("isTighter is antisymmetric", () => {
    expect(
      counterexamples(PAIRS, ([a, b]) => !(isTighter(a, b) && isTighter(b, a)) || a === b),
    ).toEqual([]);
  });

  it("isTighter is total: any two verdicts are comparable", () => {
    expect(counterexamples(PAIRS, ([a, b]) => isTighter(a, b) || isTighter(b, a))).toEqual([]);
  });
});
