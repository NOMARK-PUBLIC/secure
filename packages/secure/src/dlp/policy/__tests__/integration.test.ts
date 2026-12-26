// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { compilePolicy, PolicyCompileError } from "../compile.js";
import { exportCedar, exportRego } from "../export/index.js";
import { loadHierarchy } from "../hierarchy.js";

// End-to-end path that `nomark-secure policy compile` runs: read on-disk
// data-guard.yaml levels, prepend the in-package constitution, compile, export.
let dir: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "dataguard-"));
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

describe("loadHierarchy + compile (the CLI compile path)", () => {
  it("compiles constitution + org + repo from one file shape on disk", () => {
    writeFileSync(
      join(dir, "data-guard.org.yaml"),
      "version: 1\nlevel: org\nmatrix:\n  memory:\n    pii: redact\n",
    );
    writeFileSync(
      join(dir, "data-guard.yaml"),
      "version: 1\nlevel: repo\nextends: org\nmatrix:\n  memory:\n    pii: block\n",
    );

    const compiled = compilePolicy(loadHierarchy(dir));
    expect(compiled.levels).toEqual(["constitution", "org", "repo"]);
    expect(compiled.matrix.memory?.pii).toBe("block");
    expect(compiled.provenance.memory?.pii).toBe("repo");
    // constitutional floor still present
    expect(compiled.matrix["vendor:external"]?.pii).toBe("block");

    expect(exportRego(compiled)).toContain("package nomark.dataguard");
    expect(exportRego(compiled)).toContain('input.boundary == "memory"');
    expect(exportCedar(compiled)).toContain('@verdict("block")');
  });

  it("fails to compile a repo level that loosens a constitutional vendor floor", () => {
    writeFileSync(
      join(dir, "data-guard.yaml"),
      "version: 1\nlevel: repo\nmatrix:\n  vendor:openai:\n    pii: allow\n",
    );
    expect(() => compilePolicy(loadHierarchy(dir))).toThrow(PolicyCompileError);
  });
});
