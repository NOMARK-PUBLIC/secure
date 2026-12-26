// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Tool-call policy evaluation: allow / deny(reason) / warn.
//
// Precedence (fixed spec — settings.json deny list is the absolute floor):
//   1. settings.json permissions.deny — always deny, never overridable by secure-policy.json.
//   2. secure-policy.json rules, first match wins.
//   3. git-guardrails-style command classifier (Bash only) — deny/warn default when
//      no explicit secure-policy.json rule matched.
//   4. default-allow.

import { classifyCommand } from "./command-classify.js";
import { matchesPattern } from "./pattern-match.js";
import type {
  PolicyResult,
  SecurePolicyFile,
  SettingsDenyList,
  ToolCallContext,
} from "./types.js";

function checkSettingsDenyFloor(
  ctx: ToolCallContext,
  denyList: SettingsDenyList,
): PolicyResult | null {
  for (const pattern of denyList) {
    if (matchesPattern(pattern, ctx)) {
      return {
        verdict: "deny",
        reason: `blocked by settings.json deny list floor: ${pattern}`,
        source: "settings-deny-floor",
        matchedRule: pattern,
      };
    }
  }
  return null;
}

function checkSecurePolicy(ctx: ToolCallContext, policy: SecurePolicyFile): PolicyResult | null {
  for (const rule of policy.rules) {
    if (matchesPattern(rule.match, ctx)) {
      return {
        verdict: rule.verdict,
        reason: rule.reason,
        source: "secure-policy",
        matchedRule: rule.match,
      };
    }
  }
  return null;
}

function checkCommandClassifier(ctx: ToolCallContext): PolicyResult | null {
  if (ctx.toolName !== "Bash" || !ctx.command) return null;
  const classification = classifyCommand(ctx.command);
  if (!classification) return null;
  return {
    verdict: classification.severity,
    reason: `${classification.category}: ${classification.name}`,
    source: "command-classifier",
    matchedRule: classification.name,
  };
}

/** Evaluates a tool call against the settings-deny floor, secure-policy.json, and the command classifier. */
export function evaluatePolicy(
  ctx: ToolCallContext,
  policy: SecurePolicyFile,
  settingsDenyList: SettingsDenyList,
): PolicyResult {
  return (
    checkSettingsDenyFloor(ctx, settingsDenyList) ??
    checkSecurePolicy(ctx, policy) ??
    checkCommandClassifier(ctx) ?? {
      verdict: "allow",
      reason: "no matching rule",
      source: "default-allow",
    }
  );
}
