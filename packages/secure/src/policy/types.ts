// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Tool-call policy engine types (P1 — flat file, no hierarchy).
// P2 (US-009) migrates this into the constitutional policy hierarchy.

export type PolicyVerdict = "allow" | "deny" | "warn";

export type PolicyVerdictSource =
  | "settings-deny-floor"
  | "secure-policy"
  | "command-classifier"
  | "default-allow";

export type PolicyResult = {
  readonly verdict: PolicyVerdict;
  readonly reason: string;
  readonly source: PolicyVerdictSource;
  readonly matchedRule?: string;
};

export type SecurePolicyRule = {
  /** Pattern in settings.json permission-string shape, e.g. "Bash(rm -rf *)" or "WebFetch". */
  readonly match: string;
  readonly verdict: PolicyVerdict;
  readonly reason: string;
};

export type SecurePolicyFile = {
  readonly version: number;
  readonly rules: readonly SecurePolicyRule[];
};

/** Raw entries from settings.json permissions.deny — the absolute floor. */
export type SettingsDenyList = readonly string[];

export type ToolCallContext = {
  readonly toolName: string;
  /** Bash command text, present when toolName === "Bash". */
  readonly command?: string;
  readonly filePath?: string;
  /** Every path input the tool takes (file_path, path, notebook_path); filePath is the first. */
  readonly filePaths?: readonly string[];
  readonly urls?: readonly string[];
};

export type CommandClassification = {
  readonly name: string;
  readonly category: string;
  readonly severity: "deny" | "warn";
};
