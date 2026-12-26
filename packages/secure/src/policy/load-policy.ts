// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Loads + validates the P1 flat secure-policy.json (.nomark/config/secure-policy.json).
// P1 ships this flat file; P2 (US-009) migrates it into the constitutional hierarchy.

import { readFileSync } from "node:fs";
import type { PolicyVerdict, SecurePolicyFile, SecurePolicyRule } from "./types.js";

const VERDICTS: readonly PolicyVerdict[] = ["allow", "deny", "warn"];

export const EMPTY_POLICY: SecurePolicyFile = { version: 1, rules: [] };

function isValidRule(value: unknown): value is SecurePolicyRule {
  if (typeof value !== "object" || value === null) return false;
  const rule = value as Record<string, unknown>;
  return (
    typeof rule.match === "string" &&
    typeof rule.reason === "string" &&
    typeof rule.verdict === "string" &&
    VERDICTS.includes(rule.verdict as PolicyVerdict)
  );
}

/** Validates a parsed JSON value against the P1 flat policy schema. Throws on malformed input. */
export function parseSecurePolicy(raw: unknown): SecurePolicyFile {
  if (typeof raw !== "object" || raw === null) {
    throw new Error("secure-policy.json: expected an object at the top level");
  }
  const obj = raw as Record<string, unknown>;
  if (typeof obj.version !== "number") {
    throw new Error("secure-policy.json: missing/invalid \"version\" (number required)");
  }
  if (!Array.isArray(obj.rules)) {
    throw new Error("secure-policy.json: missing/invalid \"rules\" (array required)");
  }
  for (const [i, rule] of obj.rules.entries()) {
    if (!isValidRule(rule)) {
      throw new Error(`secure-policy.json: rules[${i}] is malformed (need match/verdict/reason)`);
    }
  }
  return { version: obj.version, rules: obj.rules as SecurePolicyRule[] };
}

/**
 * Loads the policy file from disk. Missing file → EMPTY_POLICY (fail-open at the
 * policy layer; the settings.json deny floor still applies regardless).
 */
export function loadSecurePolicy(filePath: string): SecurePolicyFile {
  let raw: string;
  try {
    raw = readFileSync(filePath, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return EMPTY_POLICY;
    throw err;
  }
  return parseSecurePolicy(JSON.parse(raw));
}
