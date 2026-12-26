// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// git-guardrails-style destructive command classifier — pattern set generalized
// from .claude/hooks/governance-capture.cjs DESTRUCTIVE_COMMANDS.
// Feeds the policy engine when no explicit secure-policy.json rule matches.

import type { CommandClassification } from "./types.js";

type Rule = {
  readonly name: string;
  readonly category: string;
  readonly severity: "deny" | "warn";
  readonly pattern: RegExp;
};

const RULES: readonly Rule[] = [
  { name: "Force push", category: "git", severity: "warn", pattern: /git\s+push\s+.*--force/ },
  { name: "Hard reset", category: "git", severity: "warn", pattern: /git\s+reset\s+--hard/ },
  {
    name: "Bypass git hooks (--no-verify)",
    category: "git",
    severity: "warn",
    pattern: /\bgit\b[^;&|]*?--no-verify\b/,
  },
  {
    name: "Bypass commit signing (--no-gpg-sign)",
    category: "git",
    severity: "warn",
    pattern: /\bgit\b[^;&|]*?--no-gpg-sign\b/,
  },
  {
    name: "Direct push to protected branch",
    category: "git",
    severity: "deny",
    pattern:
      /\bgit\b[^;&|]*?\bpush\b[^;&|]*?(?:\s|origin\s+|HEAD:|refs\/heads\/)(?:main|master)(?![\w/-])/,
  },
  { name: "Drop table", category: "database", severity: "deny", pattern: /drop\s+table/i },
  {
    name: "Delete from (no where)",
    category: "database",
    severity: "deny",
    pattern: /delete\s+from\s+\w+\s*;/i,
  },
  {
    name: "Recursive delete",
    category: "filesystem",
    severity: "deny",
    pattern: /rm\s+-rf?\s+(?:\/|~|\$HOME|\.\.)/i,
  },
  { name: "Chmod 777", category: "filesystem", severity: "warn", pattern: /chmod\s+777/ },
  { name: "Truncate table", category: "database", severity: "deny", pattern: /truncate\s+table/i },
];

/** Classifies a Bash command string; returns null when nothing matched (benign). */
export function classifyCommand(command: string): CommandClassification | null {
  if (typeof command !== "string" || command.length === 0) return null;
  for (const rule of RULES) {
    if (rule.pattern.test(command)) {
      return { name: rule.name, category: rule.category, severity: rule.severity };
    }
  }
  return null;
}
