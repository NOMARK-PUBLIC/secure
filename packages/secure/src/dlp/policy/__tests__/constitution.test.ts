// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { CONSTITUTION, CONSTITUTION_INVARIANTS } from "../constitution.js";

describe("compiled immutable constitution base", () => {
  it("is the constitution level and extends nothing", () => {
    expect(CONSTITUTION.level).toBe("constitution");
    expect(CONSTITUTION.extends).toBeUndefined();
  });

  it("carries CHARTER-derived floors (no PII to external vendors)", () => {
    expect(CONSTITUTION.matrix["vendor:external"]?.pii).toBe("block");
    expect(CONSTITUTION.matrix.transcript?.confidential).toBe("redact");
  });

  it("is deep-frozen — it cannot be mutated at runtime", () => {
    expect(Object.isFrozen(CONSTITUTION)).toBe(true);
    expect(Object.isFrozen(CONSTITUTION.matrix)).toBe(true);
    expect(Object.isFrozen(CONSTITUTION.matrix["vendor:external"])).toBe(true);
    expect(() => {
      // @ts-expect-error — mutation attempt must not take effect
      CONSTITUTION.matrix["vendor:external"].pii = "allow";
    }).toThrow();
    expect(CONSTITUTION.matrix["vendor:external"]?.pii).toBe("block");
  });

  it("every invariant carries a CHARTER article reference and a statement", () => {
    expect(CONSTITUTION_INVARIANTS.length).toBeGreaterThan(0);
    for (const inv of CONSTITUTION_INVARIANTS) {
      expect(inv.id).toMatch(/\S/);
      expect(inv.charter_ref).toMatch(/Article/);
      expect(inv.statement).toMatch(/\S/);
    }
  });
});
