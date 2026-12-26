// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { FLOW_LATTICE, isTighter, maxVerdict, rank } from "../lattice.js";

describe("flow verdict lattice", () => {
  it("orders allow < tokenize < redact < block", () => {
    expect(FLOW_LATTICE).toEqual(["allow", "tokenize", "redact", "block"]);
    expect(rank("allow")).toBeLessThan(rank("tokenize"));
    expect(rank("tokenize")).toBeLessThan(rank("redact"));
    expect(rank("redact")).toBeLessThan(rank("block"));
  });

  it("maxVerdict returns the tighter of two verdicts", () => {
    expect(maxVerdict("allow", "block")).toBe("block");
    expect(maxVerdict("redact", "tokenize")).toBe("redact");
    expect(maxVerdict("allow", "allow")).toBe("allow");
    expect(maxVerdict("block", "redact")).toBe("block");
  });

  it("isTighter is true only when child >= parent", () => {
    expect(isTighter("block", "redact")).toBe(true);
    expect(isTighter("redact", "redact")).toBe(true);
    expect(isTighter("allow", "block")).toBe(false);
    expect(isTighter("tokenize", "redact")).toBe(false);
  });
});
