// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { CONSTITUTION } from "../constitution.js";
import { compilePolicy, PolicyCompileError } from "../compile.js";
import type { PolicyLevel } from "../types.js";

const org: PolicyLevel = {
  version: 1,
  level: "org",
  extends: "cloud",
  matrix: {
    memory: { pii: "redact" },
    "vendor:anthropic": { pii: "block" },
  },
};

function repo(matrix: PolicyLevel["matrix"]): PolicyLevel {
  return { version: 1, level: "repo", extends: "org", matrix };
}

describe("compilePolicy — hierarchy + per-cell max() merge", () => {
  it("merges constitution -> org -> repo, raising verdicts per cell", () => {
    const compiled = compilePolicy([CONSTITUTION, org, repo({ memory: { pii: "block" } })]);
    expect(compiled.levels).toEqual(["constitution", "org", "repo"]);
    // org set memory.pii=redact, repo raised it to block
    expect(compiled.matrix.memory?.pii).toBe("block");
    expect(compiled.provenance.memory?.pii).toBe("repo");
    // constitution floor still present, untouched
    expect(compiled.matrix.transcript?.confidential).toBe("redact");
    expect(compiled.provenance.transcript?.confidential).toBe("constitution");
  });

  it("a child leaving a cell unspecified inherits the parent floor", () => {
    const compiled = compilePolicy([CONSTITUTION, org, repo({})]);
    expect(compiled.matrix.memory?.pii).toBe("redact");
    expect(compiled.provenance.memory?.pii).toBe("org");
  });
});

describe("compilePolicy — tighten-only lattice enforced at COMPILE time", () => {
  it("FAILS when a repo policy tries to loosen an org block, citing the violating + overriding levels", () => {
    let err: PolicyCompileError | undefined;
    try {
      compilePolicy([CONSTITUTION, org, repo({ "vendor:anthropic": { pii: "allow" } })]);
    } catch (e) {
      err = e as PolicyCompileError;
    }
    expect(err).toBeInstanceOf(PolicyCompileError);
    const v = err!.violations[0]!;
    expect(v.level).toBe("repo"); // the violating (loosening) level
    expect(v.boundary).toBe("vendor:anthropic");
    expect(v.class).toBe("pii");
    expect(v.attempted).toBe("allow");
    expect(v.floor).toBe("block");
    expect(v.floorLevel).toBe("org"); // the overriding (floor-setting) level
    expect(err!.message).toContain("repo");
    expect(err!.message).toContain("org");
    expect(err!.message).toContain("vendor:anthropic");
    expect(err!.message).toContain("allow < tokenize < redact < block");
  });

  it("FAILS when ANY level tries to loosen a constitutional vendor floor — the constitution cannot be overridden", () => {
    let err: PolicyCompileError | undefined;
    try {
      // pii -> vendor:openai = allow attempts to undercut the constitution's
      // vendor:external pii=block floor
      compilePolicy([CONSTITUTION, repo({ "vendor:openai": { pii: "allow" } })]);
    } catch (e) {
      err = e as PolicyCompileError;
    }
    expect(err).toBeInstanceOf(PolicyCompileError);
    expect(err!.violations[0]!.floorLevel).toBe("constitution");
    expect(err!.violations[0]!.floor).toBe("block");
  });

  it("ALLOWS a child raising a constitutional floor (redact floor -> block)", () => {
    const compiled = compilePolicy([CONSTITUTION, repo({ transcript: { confidential: "block" } })]);
    expect(compiled.matrix.transcript?.confidential).toBe("block");
    expect(compiled.provenance.transcript?.confidential).toBe("repo");
  });
});
