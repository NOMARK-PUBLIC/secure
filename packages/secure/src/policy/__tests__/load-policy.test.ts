// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { EMPTY_POLICY, loadSecurePolicy, parseSecurePolicy } from "../load-policy.js";

describe("parseSecurePolicy", () => {
  it("accepts a well-formed flat policy file", () => {
    const policy = parseSecurePolicy({
      version: 1,
      rules: [{ match: "Bash(curl *)", verdict: "deny", reason: "no outbound curl" }],
    });
    expect(policy.version).toBe(1);
    expect(policy.rules).toHaveLength(1);
  });

  it("rejects a non-object top level", () => {
    expect(() => parseSecurePolicy("not-an-object")).toThrow(/expected an object/);
  });

  it("rejects a missing version field", () => {
    expect(() => parseSecurePolicy({ rules: [] })).toThrow(/version/);
  });

  it("rejects a malformed rule (invalid verdict)", () => {
    expect(() =>
      parseSecurePolicy({
        version: 1,
        rules: [{ match: "Bash(*)", verdict: "block-everything", reason: "x" }],
      }),
    ).toThrow(/malformed/);
  });
});

describe("loadSecurePolicy", () => {
  it("returns EMPTY_POLICY (fail-open) when the file does not exist", () => {
    const policy = loadSecurePolicy("/nonexistent/path/does-not-exist/secure-policy.json");
    expect(policy).toEqual(EMPTY_POLICY);
  });
});
