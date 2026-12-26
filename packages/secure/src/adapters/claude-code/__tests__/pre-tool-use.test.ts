// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { runPreToolUse, toHookResult, toToolCallContext } from "../pre-tool-use.js";
import type { SecurePolicyFile, SettingsDenyList } from "../../../policy/types.js";

const emptyPolicy: SecurePolicyFile = { version: 1, rules: [] };
const noDeny: SettingsDenyList = [];

describe("toToolCallContext", () => {
  it("extracts tool name, command, and file path from a raw hook payload", () => {
    const ctx = toToolCallContext({
      tool_name: "Bash",
      tool_input: { command: "ls -la" },
    });
    expect(ctx).toEqual({ toolName: "Bash", command: "ls -la", filePath: undefined });
  });
});

describe("toHookResult", () => {
  it("maps deny to exit code 2 (fail-closed)", () => {
    const result = toHookResult({ verdict: "deny", reason: "blocked", source: "settings-deny-floor" });
    expect(result.exitCode).toBe(2);
    expect(result.stderr).toContain("DENY");
  });

  it("maps warn to exit code 0 with a surfaced message", () => {
    const result = toHookResult({ verdict: "warn", reason: "risky", source: "command-classifier" });
    expect(result.exitCode).toBe(0);
    expect(result.stderr).toContain("WARN");
  });

  it("maps allow to exit code 0 with no stderr", () => {
    const result = toHookResult({ verdict: "allow", reason: "no matching rule", source: "default-allow" });
    expect(result.exitCode).toBe(0);
    expect(result.stderr).toBeUndefined();
  });
});

describe("runPreToolUse", () => {
  it("blocks a destructive command fixture with exit code 2", () => {
    const raw = JSON.stringify({
      tool_name: "Bash",
      tool_input: { command: "rm -rf /" },
    });
    const denyList: SettingsDenyList = ["Bash(rm -rf *)"];
    const result = runPreToolUse(raw, { policy: emptyPolicy, settingsDenyList: denyList });
    expect(result.exitCode).toBe(2);
    expect(result.stderr).toContain("blocked by settings.json deny list floor");
  });

  it("passes a benign command fixture with exit code 0", () => {
    const raw = JSON.stringify({
      tool_name: "Bash",
      tool_input: { command: "ls -la" },
    });
    const result = runPreToolUse(raw, { policy: emptyPolicy, settingsDenyList: noDeny });
    expect(result.exitCode).toBe(0);
    expect(result.stderr).toBeUndefined();
  });

  it("blocks via secure-policy.json deny rule even without a settings.json entry", () => {
    const raw = JSON.stringify({
      tool_name: "Bash",
      tool_input: { command: "curl http://evil.example" },
    });
    const policy: SecurePolicyFile = {
      version: 1,
      rules: [{ match: "Bash(curl *)", verdict: "deny", reason: "outbound curl disallowed" }],
    };
    const result = runPreToolUse(raw, { policy, settingsDenyList: noDeny });
    expect(result.exitCode).toBe(2);
    expect(result.stderr).toContain("outbound curl disallowed");
  });

  it("fails gracefully (exit 0) on malformed JSON input rather than crashing the hook", () => {
    const result = runPreToolUse("not-json{", { policy: emptyPolicy, settingsDenyList: noDeny });
    expect(result.exitCode).toBe(0);
  });

  it("settings.json deny floor still blocks even when secure-policy.json tries to allow it", () => {
    const raw = JSON.stringify({
      tool_name: "Bash",
      tool_input: { command: "rm -rf /" },
    });
    const denyList: SettingsDenyList = ["Bash(rm -rf *)"];
    const permissivePolicy: SecurePolicyFile = {
      version: 1,
      rules: [{ match: "Bash(rm -rf *)", verdict: "allow", reason: "override attempt" }],
    };
    const result = runPreToolUse(raw, { policy: permissivePolicy, settingsDenyList: denyList });
    expect(result.exitCode).toBe(2);
    expect(result.stderr).not.toContain("override attempt");
  });
});
