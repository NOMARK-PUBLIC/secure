// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
// Deep-import P1 (SEC-US-008 owns the barrel; we import the modules directly).
import { evaluatePolicy } from "../../../policy/evaluate.js";
import { parseSecurePolicy } from "../../../policy/load-policy.js";
import type { SecurePolicyFile, SettingsDenyList, ToolCallContext } from "../../../policy/types.js";
import { evaluate, makeUnifiedPolicy } from "../engine.js";
import type { CompiledPolicy } from "../types.js";

const compiled: CompiledPolicy = {
  levels: ["constitution", "repo"],
  matrix: { "vendor:openai": { pii: "block" }, transcript: { confidential: "redact" } },
  provenance: { "vendor:openai": { pii: "constitution" }, transcript: { confidential: "repo" } },
};

describe("unified engine — data-flow dimension", () => {
  it("looks up the compiled matrix cell", () => {
    const u = makeUnifiedPolicy(compiled, { version: 1, rules: [] }, []);
    const r = evaluate(u, { kind: "flow", boundary: "vendor:openai", class: "pii" });
    expect(r).toEqual({
      dimension: "flow",
      boundary: "vendor:openai",
      class: "pii",
      verdict: "block",
      source: "compiled-matrix",
    });
  });

  it("defaults to allow for an unspecified cell", () => {
    const u = makeUnifiedPolicy(compiled, { version: 1, rules: [] }, []);
    const r = evaluate(u, { kind: "flow", boundary: "memory", class: "public" });
    expect(r.verdict).toBe("allow");
    expect(r.source).toBe("default-allow");
  });
});

// ONE engine, no dual systems: the tool-call boundary is a dimension of the
// unified engine that delegates to the *same* P1 implementation. Every P1
// golden scenario must produce an identical verdict through the unified engine.
type ToolCase = {
  readonly name: string;
  readonly ctx: ToolCallContext;
  readonly policy: SecurePolicyFile;
  readonly deny: SettingsDenyList;
};

const noDeny: SettingsDenyList = [];
const emptyPolicy: SecurePolicyFile = { version: 1, rules: [] };

const P1_GOLDENS: readonly ToolCase[] = [
  { name: "allow: benign", ctx: { toolName: "Bash", command: "ls -la" }, policy: emptyPolicy, deny: noDeny },
  { name: "deny: settings floor", ctx: { toolName: "Bash", command: "rm -rf /" }, policy: emptyPolicy, deny: ["Bash(rm -rf *)"] },
  {
    name: "deny: secure-policy rule",
    ctx: { toolName: "Bash", command: "curl http://evil.example" },
    policy: parseSecurePolicy({ version: 1, rules: [{ match: "Bash(curl *)", verdict: "deny", reason: "no curl" }] }),
    deny: noDeny,
  },
  {
    name: "warn: secure-policy rule",
    ctx: { toolName: "WebFetch" },
    policy: parseSecurePolicy({ version: 1, rules: [{ match: "WebFetch", verdict: "warn", reason: "review" }] }),
    deny: noDeny,
  },
  { name: "deny: classifier destructive", ctx: { toolName: "Bash", command: "DROP TABLE users;" }, policy: emptyPolicy, deny: noDeny },
  { name: "warn: classifier risky", ctx: { toolName: "Bash", command: "git push --force origin feature" }, policy: emptyPolicy, deny: noDeny },
  {
    name: "secure-policy precedence over classifier",
    ctx: { toolName: "Bash", command: "git push --force origin feature" },
    policy: parseSecurePolicy({ version: 1, rules: [{ match: "Bash(git push*)", verdict: "allow", reason: "ok here" }] }),
    deny: noDeny,
  },
  {
    name: "settings floor beats permissive secure-policy",
    ctx: { toolName: "Bash", command: "rm -rf /" },
    policy: parseSecurePolicy({ version: 1, rules: [{ match: "Bash(rm -rf *)", verdict: "allow", reason: "override" }] }),
    deny: ["Bash(rm -rf *)"],
  },
  {
    name: "whole-tool settings floor beats permissive secure-policy",
    ctx: { toolName: "Bash", command: "terraform apply -auto-approve" },
    policy: parseSecurePolicy({ version: 1, rules: [{ match: "Bash(terraform apply*)", verdict: "allow", reason: "x" }] }),
    deny: ["Bash(terraform apply*)"],
  },
];

describe("unified engine — tool-boundary dimension subsumes P1 (no dual systems)", () => {
  for (const c of P1_GOLDENS) {
    it(`routes P1 golden through the one engine: ${c.name}`, () => {
      const direct = evaluatePolicy(c.ctx, c.policy, c.deny);
      const u = makeUnifiedPolicy(compiled, c.policy, c.deny);
      const viaEngine = evaluate(u, { kind: "tool", ctx: c.ctx });
      if (viaEngine.dimension !== "tool") throw new Error("expected tool dimension");
      expect(viaEngine.verdict).toBe(direct.verdict);
      expect(viaEngine.source).toBe(direct.source);
      expect(viaEngine.reason).toBe(direct.reason);
    });
  }
});
