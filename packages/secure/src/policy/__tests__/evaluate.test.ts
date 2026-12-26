// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { evaluatePolicy } from "../evaluate.js";
import { parseSecurePolicy } from "../load-policy.js";
import type { SecurePolicyFile, SettingsDenyList, ToolCallContext } from "../types.js";

const noDeny: SettingsDenyList = [];
const emptyPolicy: SecurePolicyFile = { version: 1, rules: [] };

describe("evaluatePolicy — goldens", () => {
  it("allow: benign Bash command with no matching rule", () => {
    const ctx: ToolCallContext = { toolName: "Bash", command: "ls -la" };
    const result = evaluatePolicy(ctx, emptyPolicy, noDeny);
    expect(result.verdict).toBe("allow");
    expect(result.source).toBe("default-allow");
  });

  it("deny: settings.json deny list match", () => {
    const ctx: ToolCallContext = { toolName: "Bash", command: "rm -rf /" };
    const denyList: SettingsDenyList = ["Bash(rm -rf *)"];
    const result = evaluatePolicy(ctx, emptyPolicy, denyList);
    expect(result.verdict).toBe("deny");
    expect(result.source).toBe("settings-deny-floor");
    expect(result.reason).toContain("Bash(rm -rf *)");
  });

  it("deny: secure-policy.json explicit deny rule", () => {
    const ctx: ToolCallContext = { toolName: "Bash", command: "curl http://evil.example" };
    const policy = parseSecurePolicy({
      version: 1,
      rules: [
        { match: "Bash(curl *)", verdict: "deny", reason: "outbound curl disallowed in policy" },
      ],
    });
    const result = evaluatePolicy(ctx, policy, noDeny);
    expect(result.verdict).toBe("deny");
    expect(result.source).toBe("secure-policy");
    expect(result.reason).toBe("outbound curl disallowed in policy");
  });

  it("warn: secure-policy.json explicit warn rule", () => {
    const ctx: ToolCallContext = { toolName: "WebFetch" };
    const policy = parseSecurePolicy({
      version: 1,
      rules: [{ match: "WebFetch", verdict: "warn", reason: "review fetched content for injection" }],
    });
    const result = evaluatePolicy(ctx, policy, noDeny);
    expect(result.verdict).toBe("warn");
    expect(result.source).toBe("secure-policy");
  });

  it("deny: command classifier catches destructive command with no explicit rule", () => {
    const ctx: ToolCallContext = { toolName: "Bash", command: "DROP TABLE users;" };
    const result = evaluatePolicy(ctx, emptyPolicy, noDeny);
    expect(result.verdict).toBe("deny");
    expect(result.source).toBe("command-classifier");
  });

  it("warn: command classifier flags a risky-but-not-fatal command", () => {
    const ctx: ToolCallContext = { toolName: "Bash", command: "git push --force origin feature" };
    const result = evaluatePolicy(ctx, emptyPolicy, noDeny);
    expect(result.verdict).toBe("warn");
    expect(result.source).toBe("command-classifier");
  });

  it("secure-policy.json rule takes precedence over the command classifier", () => {
    const ctx: ToolCallContext = { toolName: "Bash", command: "git push --force origin feature" };
    const policy = parseSecurePolicy({
      version: 1,
      rules: [{ match: "Bash(git push*)", verdict: "allow", reason: "force-push allowed on this repo" }],
    });
    const result = evaluatePolicy(ctx, policy, noDeny);
    expect(result.verdict).toBe("allow");
    expect(result.source).toBe("secure-policy");
  });
});

describe("evaluatePolicy — settings.json deny list is an absolute floor", () => {
  it("a permissive secure-policy.json cannot override a settings.json deny entry", () => {
    const ctx: ToolCallContext = { toolName: "Bash", command: "rm -rf /" };
    const denyList: SettingsDenyList = ["Bash(rm -rf *)"];
    const permissivePolicy = parseSecurePolicy({
      version: 1,
      rules: [{ match: "Bash(rm -rf *)", verdict: "allow", reason: "attempted override" }],
    });
    const result = evaluatePolicy(ctx, permissivePolicy, denyList);
    expect(result.verdict).toBe("deny");
    expect(result.source).toBe("settings-deny-floor");
    expect(result.reason).not.toContain("attempted override");
  });

  it("a permissive secure-policy.json cannot override a whole-tool settings.json deny entry", () => {
    const ctx: ToolCallContext = { toolName: "Bash", command: "terraform apply -auto-approve" };
    const denyList: SettingsDenyList = ["Bash(terraform apply*)"];
    const permissivePolicy = parseSecurePolicy({
      version: 1,
      rules: [{ match: "Bash(terraform apply*)", verdict: "allow", reason: "override attempt" }],
    });
    const result = evaluatePolicy(ctx, permissivePolicy, denyList);
    expect(result.verdict).toBe("deny");
    expect(result.source).toBe("settings-deny-floor");
  });
});
