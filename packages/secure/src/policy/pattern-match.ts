// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// settings.json-shaped permission pattern matching: "Bash(rm -rf *)", "WebFetch", "Bash(git push*)".
// Shared by the settings-deny floor and secure-policy.json rule matching.

import type { ToolCallContext } from "./types.js";

function globToRegExp(glob: string): RegExp {
  const escaped = glob.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  return new RegExp(`^${escaped}$`);
}

/** Builds the string a call-site argument (Bash command / file path) is matched against. */
function argFor(ctx: ToolCallContext): string {
  if (ctx.toolName === "Bash") return ctx.command ?? "";
  return ctx.filePath ?? "";
}

/**
 * Returns true when `pattern` (settings.json permission-string shape) matches `ctx`.
 * "ToolName" alone blocks the whole tool. "ToolName(glob)" matches the tool's
 * primary argument (Bash command or file path) against the glob.
 */
export function matchesPattern(pattern: string, ctx: ToolCallContext): boolean {
  const m = /^([A-Za-z_]+)(?:\((.*)\))?$/.exec(pattern.trim());
  if (!m) return false;
  const [, toolName, argGlob] = m;
  if (toolName !== ctx.toolName) return false;
  if (argGlob === undefined) return true;
  return globToRegExp(argGlob).test(argFor(ctx));
}
