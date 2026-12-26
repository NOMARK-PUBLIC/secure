// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// PreToolUse with an approval policy layered over the reviewed tool-call policy adapter.
// Pattern adapted from humanlayer/agentlayer packages/agentlayer-core/src/hooks/approval.ts (MIT).
//
// Intent: enforce an approval policy in a PreToolUse hook without changing the reviewed
// adapter, whose bytes runtime/dispatch-manifest.json pins for secure dispatch.
// Failure Mode: fails closed. The settings deny floor and secure-policy run first and
// their block stands; refuse blocks (exit 2); ask exits 0 with permissionDecision "ask"
// on stdout, so Claude Code shows its own permission prompt and nothing runs unanswered;
// an unreadable payload blocks.
// Validation: pnpm --filter @nomark-ai/secure exec vitest run src/governance passes.
// Trust Boundary: the hook payload is harness-supplied JSON; it is parsed once here and
// again by runPreToolUse, and a payload either cannot read blocks. The approval context
// reads every path and URL key TOOL_FIELDS declares, not only command and file_path, and
// the settings deny floor and secure-policy are evaluated again against each of those
// paths, because the pinned adapter only sees tool_input.file_path.
// Invariants: a caller MUST write result.stdout to the hook's stdout as well as relaying
// exitCode and stderr. An ask exits 0 and lives only in stdout, so a caller that drops
// stdout turns every ask into a silent allow (fails open).

import {
  runPreToolUse,
  type HookRunResult,
  type PreToolUseHookInput,
  type RunPreToolUseOptions,
} from "../adapters/claude-code/pre-tool-use.js";
import { evaluatePolicy } from "../policy/evaluate.js";
import { loadSecurePolicy } from "../policy/load-policy.js";
import { decideToolCall, type ApprovalContext } from "./approvals.js";
import { toolCallContextFromInput } from "./effects.js";

export type RunPreToolUseWithApprovalsOptions = RunPreToolUseOptions & { readonly approvals: ApprovalContext };

export type ApprovalHookRunResult = HookRunResult & { readonly stdout?: string };

/** runPreToolUse, then the approval policy: allow passes the adapter's result through. */
export function runPreToolUseWithApprovals(
  rawInput: string,
  options: RunPreToolUseWithApprovalsOptions,
): ApprovalHookRunResult {
  let parsed: PreToolUseHookInput;
  try {
    parsed = JSON.parse(rawInput) as PreToolUseHookInput;
  } catch {
    return { exitCode: 2, stderr: "[SECURE] REFUSE: the hook payload is not readable JSON (source: approval-policy)\n" };
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { exitCode: 2, stderr: "[SECURE] REFUSE: the hook payload is not an object (source: approval-policy)\n" };
  }
  const hook = runPreToolUse(rawInput, options);
  if (hook.exitCode === 2) return hook;
  const toolInput: unknown = parsed.tool_input;
  const input =
    toolInput !== null && typeof toolInput === "object" && !Array.isArray(toolInput)
      ? (toolInput as Readonly<Record<string, unknown>>)
      : {};
  const ctx = toolCallContextFromInput(parsed.tool_name ?? "", input);
  const policy =
    options.policy ?? (options.policyFilePath ? loadSecurePolicy(options.policyFilePath) : { version: 1, rules: [] });
  for (const filePath of ctx.filePaths ?? []) {
    const result = evaluatePolicy({ toolName: ctx.toolName, filePath }, policy, options.settingsDenyList);
    if (result.verdict === "deny") {
      return { exitCode: 2, stderr: `[SECURE] DENY: ${result.reason} (source: ${result.source})\n` };
    }
  }
  const decision = decideToolCall(ctx, options.approvals);
  if (decision.disposition === "refuse") {
    return { exitCode: 2, stderr: `[SECURE] REFUSE: ${decision.reason} (source: approval-policy)\n` };
  }
  if (decision.disposition === "ask") {
    const hookSpecificOutput = {
      hookEventName: "PreToolUse",
      permissionDecision: "ask",
      permissionDecisionReason: `Needs the owner's approval: ${decision.reason} (source: approval-policy)`,
    };
    return { ...hook, exitCode: 0, stdout: JSON.stringify({ hookSpecificOutput }) };
  }
  return hook;
}
