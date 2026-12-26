// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Claude Code PreToolUse hook adapter — enforces the tool-call policy engine.
// Fail-closed on deny: hook exit code 2 blocks the tool call.

import { evaluatePolicy } from "../../policy/evaluate.js";
import { loadSecurePolicy } from "../../policy/load-policy.js";
import type {
  PolicyResult,
  SecurePolicyFile,
  SettingsDenyList,
  ToolCallContext,
} from "../../policy/types.js";

export const HOOK_ID = "secure-pre-tool-use";
export const HOOK_EVENTS = ["PreToolUse"] as const;

export type PreToolUseHookInput = {
  readonly tool_name?: string;
  readonly tool_input?: {
    readonly command?: string;
    readonly file_path?: string;
  };
};

export type HookRunResult = {
  readonly exitCode: 0 | 2;
  readonly stderr?: string;
};

/** Extracts the policy-relevant call context from a raw Claude Code hook payload. */
export function toToolCallContext(input: PreToolUseHookInput): ToolCallContext {
  return {
    toolName: input.tool_name ?? "",
    command: input.tool_input?.command,
    filePath: input.tool_input?.file_path,
  };
}

/** Maps a policy verdict to a hook result. deny -> exit 2 (fail-closed); allow/warn -> exit 0. */
export function toHookResult(result: PolicyResult): HookRunResult {
  if (result.verdict === "deny") {
    return {
      exitCode: 2,
      stderr: `[SECURE] DENY: ${result.reason} (source: ${result.source})\n`,
    };
  }
  if (result.verdict === "warn") {
    return {
      exitCode: 0,
      stderr: `[SECURE] WARN: ${result.reason} (source: ${result.source})\n`,
    };
  }
  return { exitCode: 0 };
}

export type RunPreToolUseOptions = {
  readonly policy?: SecurePolicyFile;
  readonly policyFilePath?: string;
  readonly settingsDenyList: SettingsDenyList;
};

/** Runs the adapter against a raw hook payload (JSON string) and options. Never throws on malformed input. */
export function runPreToolUse(rawInput: string, options: RunPreToolUseOptions): HookRunResult {
  let parsed: PreToolUseHookInput;
  try {
    parsed = JSON.parse(rawInput);
  } catch {
    return { exitCode: 0 };
  }

  const policy =
    options.policy ??
    (options.policyFilePath ? loadSecurePolicy(options.policyFilePath) : { version: 1, rules: [] });

  const ctx = toToolCallContext(parsed);
  const result = evaluatePolicy(ctx, policy, options.settingsDenyList);
  return toHookResult(result);
}
