// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { parseDataGuardLevel } from "../load.js";

const REPO_YAML = `# repo-level data-guard policy
version: 1
level: repo
extends: org
matrix:
  memory:
    pii: block
    confidential: redact
  vendor:openai:
    pii: block
`;

describe("parseDataGuardLevel — one file shape at every level", () => {
  it("parses version, level, extends, and the boundary x class matrix", () => {
    const level = parseDataGuardLevel(REPO_YAML);
    expect(level.version).toBe(1);
    expect(level.level).toBe("repo");
    expect(level.extends).toBe("org");
    expect(level.matrix.memory?.pii).toBe("block");
    expect(level.matrix.memory?.confidential).toBe("redact");
    expect(level.matrix["vendor:openai"]?.pii).toBe("block");
  });

  it("tolerates comments and blank lines", () => {
    const level = parseDataGuardLevel("\n# a comment\nversion: 1\nlevel: session\nmatrix:\n  transcript:\n    pii: redact\n");
    expect(level.level).toBe("session");
    expect(level.matrix.transcript?.pii).toBe("redact");
    expect(level.extends).toBeUndefined();
  });

  it("rejects an unknown level name", () => {
    expect(() => parseDataGuardLevel("version: 1\nlevel: galaxy\nmatrix: {}\n")).toThrow(/level/i);
  });

  it("rejects an out-of-lattice verdict", () => {
    expect(() =>
      parseDataGuardLevel("version: 1\nlevel: repo\nmatrix:\n  memory:\n    pii: obliterate\n"),
    ).toThrow(/verdict/i);
  });

  it("rejects a missing version", () => {
    expect(() => parseDataGuardLevel("level: repo\nmatrix: {}\n")).toThrow(/version/i);
  });
});
