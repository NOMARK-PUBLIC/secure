// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { runPreToolUse } from "../../adapters/claude-code/pre-tool-use.js";
import { EMPTY_APPROVAL_POLICY, setApproval, type ApprovalContext } from "../approvals.js";
import { runPreToolUseWithApprovals, type ApprovalHookRunResult } from "../pre-tool-use-approvals.js";

const approvals: ApprovalContext = {
  policy: setApproval(EMPTY_APPROVAL_POLICY, "publish", "refuse", "person"),
  autoMode: true,
  workspaceRoot: "/work/project",
};
const base = { policy: { version: 1, rules: [] }, settingsDenyList: ["Bash(sudo *)"] };

function run(input: object): ApprovalHookRunResult {
  return runPreToolUseWithApprovals(JSON.stringify(input), { ...base, approvals });
}

describe("PreToolUse with an approval policy", () => {
  it("leaves the reviewed adapter unchanged", () => {
    expect(runPreToolUse(JSON.stringify({ tool_name: "Bash", tool_input: { command: "git push origin feature" } }), base)).toEqual({ exitCode: 0 });
    expect(runPreToolUse("{ not json", base)).toEqual({ exitCode: 0 });
  });

  it("blocks refuse, hands ask to Claude Code's own permission prompt, and passes allow through", () => {
    const refused = run({ tool_name: "Bash", tool_input: { command: "git push origin feature" } });
    expect(refused.exitCode).toBe(2);
    expect(refused.stderr).toContain("REFUSE");
    expect(refused.stdout).toBeUndefined();
    const asked = run({ tool_name: "Bash", tool_input: { command: "rm build.log" } });
    expect(asked.exitCode).toBe(0);
    expect(JSON.parse(asked.stdout ?? "")).toEqual({
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "ask",
        permissionDecisionReason: "Needs the owner's approval: ask for deletes (Auto mode) (source: approval-policy)",
      },
    });
    expect(run({ tool_name: "Read", tool_input: { file_path: "src/a.ts" } })).toEqual({ exitCode: 0 });
  });

  it("asks when a Grep path reaches a protected file", () => {
    const guarded = { ...approvals, protectedPaths: [".nomark/policy/approvals.json"] };
    const raw = JSON.stringify({ tool_name: "Grep", tool_input: { pattern: "chosen", path: ".nomark/policy/approvals.json" } });
    const asked = runPreToolUseWithApprovals(raw, { ...base, approvals: guarded });
    expect(asked.exitCode).toBe(0);
    expect(JSON.parse(asked.stdout ?? "").hookSpecificOutput.permissionDecision).toBe("ask");
    const plain = JSON.stringify({ tool_name: "Grep", tool_input: { pattern: "chosen", path: "src" } });
    expect(runPreToolUseWithApprovals(plain, { ...base, approvals: guarded })).toEqual({ exitCode: 0 });
  });

  it("applies secure-policy path rules to every path field a tool takes", () => {
    const guarded = { ...base, policy: { version: 1 as const, rules: [{ match: "Grep(secrets/*)", verdict: "deny" as const, reason: "no secret search" }] } };
    const raw = JSON.stringify({ tool_name: "Grep", tool_input: { pattern: "key", path: "secrets/prod" } });
    expect(runPreToolUse(raw, guarded)).toEqual({ exitCode: 0 });
    const denied = runPreToolUseWithApprovals(raw, { ...guarded, approvals });
    expect(denied.exitCode).toBe(2);
    expect(denied.stderr).toContain("no secret search");
    expect(denied.stderr).toContain("secure-policy");
    const settingsFloor = { ...base, settingsDenyList: ["NotebookEdit(vault/*)"] };
    const nb = JSON.stringify({ tool_name: "NotebookEdit", tool_input: { notebook_path: "vault/a.ipynb", new_source: "" } });
    expect(runPreToolUseWithApprovals(nb, { ...settingsFloor, approvals }).exitCode).toBe(2);
    const plain = JSON.stringify({ tool_name: "Grep", tool_input: { pattern: "key", path: "src" } });
    expect(runPreToolUseWithApprovals(plain, { ...guarded, approvals })).toEqual({ exitCode: 0 });
  });

  it("blocks a payload it cannot read", () => {
    for (const raw of ["{ not json", "null", "[]", "7"]) {
      const blocked = runPreToolUseWithApprovals(raw, { ...base, approvals });
      expect(blocked.exitCode).toBe(2);
      expect(blocked.stderr).toContain("REFUSE");
    }
  });

  it("keeps the settings deny floor first", () => {
    const denied = run({ tool_name: "Bash", tool_input: { command: "sudo ls" } });
    expect(denied.exitCode).toBe(2);
    expect(denied.stderr).toContain("settings-deny-floor");
  });
});
