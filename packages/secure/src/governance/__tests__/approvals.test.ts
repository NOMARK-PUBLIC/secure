// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  ACTION_KINDS,
  ApprovalChangeRefused,
  EMPTY_APPROVAL_POLICY,
  callerFromEnv,
  decideToolCall,
  defaultDisposition,
  effectiveDisposition,
  kindsForEffects,
  parseApprovalPolicy,
  setApproval,
  toPermissionPromptReply,
  type ApprovalContext,
  type ApprovalPolicy,
} from "../approvals.js";
import { classifyToolEffects, toolCallContextFromInput } from "../effects.js";

const ROOT = "/work/project";

function context(policy: ApprovalPolicy = EMPTY_APPROVAL_POLICY, autoMode = true): ApprovalContext {
  return { policy, autoMode, workspaceRoot: ROOT, protectedPaths: [".nomark/policy/approvals.json"] };
}

describe("approval policy", () => {
  it("lets the person loosen and tighten any kind", () => {
    const open = setApproval(EMPTY_APPROVAL_POLICY, "publish", "allow", "person");
    expect(effectiveDisposition(open, "publish", false)).toBe("allow");
    const shut = setApproval(open, "publish", "refuse", "person");
    expect(effectiveDisposition(shut, "publish", true)).toBe("refuse");
    expect(setApproval(shut, "publish", "default", "person").chosen).toEqual({});
  });

  it("refuses every loosening by an agent and leaves the policy unchanged", () => {
    const refused = setApproval(EMPTY_APPROVAL_POLICY, "web", "refuse", "person");
    expect(() => setApproval(refused, "web", "allow", "agent")).toThrow(ApprovalChangeRefused);
    expect(() => setApproval(refused, "web", "ask", "agent")).toThrow(ApprovalChangeRefused);
    expect(() => setApproval(refused, "web", "default", "agent")).toThrow(ApprovalChangeRefused);
    expect(refused.chosen.web).toBe("refuse");
  });

  it("judges loosening with Auto mode on and off, so a later switch hands nothing back", () => {
    expect(defaultDisposition("commands", true)).toBe("allow");
    expect(defaultDisposition("commands", false)).toBe("ask");
    expect(() => setApproval(EMPTY_APPROVAL_POLICY, "commands", "allow", "agent")).toThrow(ApprovalChangeRefused);
    const asked = setApproval(EMPTY_APPROVAL_POLICY, "commands", "ask", "agent");
    expect(asked.chosen.commands).toBe("ask");
    expect(() => setApproval(asked, "commands", "default", "agent")).toThrow(ApprovalChangeRefused);
  });

  it("lets an agent tighten any kind", () => {
    let policy = EMPTY_APPROVAL_POLICY;
    for (const kind of ACTION_KINDS) policy = setApproval(policy, kind, "refuse", "agent");
    for (const kind of ACTION_KINDS) {
      expect(effectiveDisposition(policy, kind, true)).toBe("refuse");
      expect(effectiveDisposition(policy, kind, false)).toBe("refuse");
    }
  });

  it("rejects unknown kinds and dispositions instead of ignoring them", () => {
    expect(() => setApproval(EMPTY_APPROVAL_POLICY, "everything" as never, "allow", "person")).toThrow(TypeError);
    expect(() => setApproval(EMPTY_APPROVAL_POLICY, "web", "maybe" as never, "person")).toThrow(TypeError);
    expect(parseApprovalPolicy({ version: 1, chosen: { publish: "refuse" } }).chosen.publish).toBe("refuse");
    const refused = setApproval(EMPTY_APPROVAL_POLICY, "web", "refuse", "person");
    for (const key of ["constructor", "toString", "__proto__", "hasOwnProperty"]) {
      expect(() => setApproval(refused, "web", key as never, "agent")).toThrow(TypeError);
      expect(() => parseApprovalPolicy({ version: 1, chosen: { web: key } })).toThrow(TypeError);
    }
    expect(effectiveDisposition(refused, "web", true)).toBe("refuse");
    for (const raw of [null, { version: 2, chosen: {} }, { version: 1, chosen: [] }, { version: 1, chosen: { any: "allow" } }, { version: 1, chosen: { web: "yes" } }]) {
      expect(() => parseApprovalPolicy(raw)).toThrow(TypeError);
    }
  });

  it("treats a process started by an agent as the agent", () => {
    expect(callerFromEnv({ CLAUDECODE: "1" })).toBe("agent");
    expect(callerFromEnv({ NOMARK_AGENT: "1" })).toBe("agent");
    expect(callerFromEnv({ CLAUDECODE: "0" })).toBe("person");
    expect(callerFromEnv({})).toBe("person");
  });
});

describe("deciding a tool call", () => {
  it("allows reads and writes inside the workspace without any kind", () => {
    expect(decideToolCall({ toolName: "Read", filePath: "src/a.ts" }, context())).toMatchObject({ disposition: "allow", kinds: [] });
    expect(decideToolCall({ toolName: "Write", filePath: `${ROOT}/src/a.ts` }, context()).kinds).toEqual([]);
  });

  it("treats a write whose target is unknown as outside the workspace", () => {
    expect(decideToolCall({ toolName: "NotebookEdit" }, context()).kinds).toEqual(["outside_files"]);
  });

  it("follows a symlinked folder out of the workspace, for a file that does not exist yet", () => {
    const base = mkdtempSync(join(tmpdir(), "approvals-"));
    try {
      const ws = join(base, "ws");
      mkdirSync(join(ws, "src"), { recursive: true });
      mkdirSync(join(base, "outside"));
      symlinkSync(join(base, "outside"), join(ws, "linked"));
      writeFileSync(join(base, "outside", "approvals.json"), "{}");
      symlinkSync(join(base, "outside", "approvals.json"), join(ws, "policy-link.json"));
      const ctx: ApprovalContext = { ...context(), workspaceRoot: ws, protectedPaths: ["policy-link.json"] };
      expect(decideToolCall({ toolName: "Write", filePath: join(ws, "linked", "new", "target.ts") }, ctx).kinds).toEqual(["outside_files"]);
      expect(decideToolCall({ toolName: "Write", filePath: "linked/target.ts" }, ctx).kinds).toEqual(["outside_files"]);
      expect(decideToolCall({ toolName: "Write", filePath: join(ws, "src", "new.ts") }, ctx).kinds).toEqual([]);
      expect(decideToolCall({ toolName: "Edit", filePath: join(base, "outside", "approvals.json") }, ctx).kinds).toEqual(["outside_files", "system"]);
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  });

  it("files writes outside the workspace, including through .., as outside_files", () => {
    expect(decideToolCall({ toolName: "Write", filePath: "/etc/hosts" }, context()).kinds).toEqual(["outside_files"]);
    expect(decideToolCall({ toolName: "Edit", filePath: "../other/x.ts" }, context()).disposition).toBe("ask");
  });

  it("takes the strictest kind and names the kinds that decided it", () => {
    const policy = setApproval(EMPTY_APPROVAL_POLICY, "publish", "refuse", "person");
    const decision = decideToolCall({ toolName: "Bash", command: "git push origin main" }, context(policy));
    expect(decision.kinds).toEqual(["web", "commands", "publish"]);
    expect(decision.disposition).toBe("refuse");
    expect(decision.reason).toContain("publish");
    expect(decision.reason).not.toContain("commands");
  });

  it("asks for everything with Auto mode off", () => {
    expect(decideToolCall({ toolName: "Bash", command: "ls" }, context(EMPTY_APPROVAL_POLICY, false)).disposition).toBe("ask");
    expect(decideToolCall({ toolName: "Bash", command: "ls" }, context()).disposition).toBe("allow");
  });

  it("counts touching the approvals policy itself as a system change", () => {
    const viaShell = decideToolCall({ toolName: "Bash", command: "echo {} > .nomark/policy/approvals.json" }, context());
    expect(viaShell.kinds).toContain("system");
    expect(viaShell.disposition).toBe("ask");
    const viaEdit = decideToolCall({ toolName: "Edit", filePath: ".nomark/policy/approvals.json" }, context());
    expect(viaEdit.kinds).toEqual(["system"]);
    expect(kindsForEffects(classifyToolEffects({ toolName: "Read" }), { toolName: "Read" }, ROOT)).toEqual([]);
  });

  it("checks every path a tool takes against the protected paths", () => {
    const grep = decideToolCall(toolCallContextFromInput("Grep", { pattern: "chosen", path: ".nomark/policy/approvals.json" }), context());
    expect(grep.kinds).toEqual(["system"]);
    expect(grep.disposition).toBe("ask");
    const glob = decideToolCall({ toolName: "Glob", filePaths: ["src", `${ROOT}/.nomark/policy/approvals.json`] }, context());
    expect(glob.kinds).toEqual(["system"]);
    expect(decideToolCall(toolCallContextFromInput("Grep", { pattern: "x", path: "src" }), context()).kinds).toEqual([]);
  });

  it("flags a search whose directory holds a protected path", () => {
    for (const dir of [".nomark/policy", ".nomark", ".", ROOT, `${ROOT}/.nomark/`]) {
      expect(decideToolCall(toolCallContextFromInput("Grep", { pattern: "chosen", path: dir }), context()).kinds).toEqual(["system"]);
      expect(decideToolCall(toolCallContextFromInput("Glob", { pattern: "**", path: dir }), context()).kinds).toEqual(["system"]);
    }
    expect(decideToolCall(toolCallContextFromInput("Grep", { pattern: "x", path: ".nomark/other" }), context()).kinds).toEqual([]);
    expect(decideToolCall(toolCallContextFromInput("Grep", { pattern: "x", path: ".nomark/policy/approvals.json.bak" }), context()).kinds).toEqual([]);
  });

  it("checks filePath even when filePaths is given and empty", () => {
    expect(decideToolCall({ toolName: "Read", filePath: ".nomark/policy/approvals.json", filePaths: [] }, context()).kinds).toEqual(["system"]);
    expect(decideToolCall({ toolName: "Write", filePath: "/etc/hosts", filePaths: [] }, context()).kinds).toEqual(["outside_files"]);
    expect(decideToolCall({ toolName: "Write", filePath: "src/a.ts", filePaths: [] }, context()).kinds).toEqual([]);
  });

  it("files a write outside the workspace when any of its paths is outside", () => {
    expect(decideToolCall(toolCallContextFromInput("NotebookEdit", { notebook_path: "nb/a.ipynb" }), context()).kinds).toEqual([]);
    expect(decideToolCall({ toolName: "Write", filePaths: ["src/a.ts", "/etc/hosts"] }, context()).kinds).toEqual(["outside_files"]);
  });

  it("asks before an undeclared tool runs", () => {
    expect(decideToolCall({ toolName: "mcp__x__y" }, context())).toMatchObject({ disposition: "ask", kinds: ["undeclared_tools"] });
    expect(decideToolCall({ toolName: "mcp__x__y" }, { ...context(), declared: { mcp__x__y: ["reads_files"] } }).disposition).toBe("allow");
  });
});

describe("permission-prompt reply", () => {
  it("allows with the original input, and denies ask (it cannot prompt) and refuse with the reason", () => {
    const input = { command: "ls" };
    const allow = toPermissionPromptReply(decideToolCall({ toolName: "Bash", command: "ls" }, context()), input);
    expect(allow).toEqual({ behavior: "allow", updatedInput: input });
    const ask = toPermissionPromptReply(decideToolCall({ toolName: "Bash", command: "rm x" }, context()), input);
    expect(ask).toMatchObject({ behavior: "deny" });
    expect(ask.behavior === "deny" && ask.message).toContain("Approval required");
    expect(ask.behavior === "deny" && ask.message).toContain("deletes");
    const refusing = setApproval(EMPTY_APPROVAL_POLICY, "deletes", "refuse", "person");
    const refuse = toPermissionPromptReply(decideToolCall({ toolName: "Bash", command: "rm x" }, context(refusing)), input);
    expect(refuse.behavior === "deny" && refuse.message).toContain("Refused by project policy");
  });
});
