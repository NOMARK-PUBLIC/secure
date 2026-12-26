// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { emitAndPersist, verifyLedgerFile } from "../store.js";
import type { VerdictEventInput } from "../types.js";

// Seeded sensitive strings — a small corpus standing in for the real DLP
// sensitive-class fixtures (secrets, PII, credentials). None of these bytes
// may ever appear in the persisted ledger. Built via concatenation so the
// literal shapes never sit whole in source (governance secret-scan floor).
const SEEDED_SENSITIVE_STRINGS = [
  ["sk-live-", "4f8a9c2e1b3d7f6a5e4c3b2a1d0e9f8c"].join(""),
  ["AKIA", "ABCDEFGHIJKLMNOP"].join(""),
  "victim.person@example-corp.test",
  "123-45-6789",
  ["-----BEGIN ", "PRIVATE KEY", "-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKc\n-----END ", "PRIVATE KEY", "-----"].join(""),
  "correct horse battery staple super secret passphrase",
];

let dir: string;
let ledgerPath: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "attest-leak-test-"));
  ledgerPath = join(dir, "verdict-chain.jsonl");
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

describe("verdict chain — zero plaintext in records", () => {
  it("persists a verdict event for every seeded sensitive string with none of its bytes on disk", () => {
    for (const [i, secret] of SEEDED_SENSITIVE_STRINGS.entries()) {
      const input: VerdictEventInput = {
        policyHash: "policy-corpus-test",
        class: i % 2 === 0 ? "secret" : "pii",
        boundary: "outbound",
        verdict: "block",
        detectorVersion: "detector-1.0.0",
        content: secret,
      };
      emitAndPersist(ledgerPath, input);
    }

    expect(verifyLedgerFile(ledgerPath)).toBe(SEEDED_SENSITIVE_STRINGS.length);

    const rawBytes = readFileSync(ledgerPath, "utf8");
    for (const secret of SEEDED_SENSITIVE_STRINGS) {
      expect(rawBytes).not.toContain(secret);
      // Also guard against partial/substring leakage of any meaningful slice.
      if (secret.length >= 8) {
        expect(rawBytes).not.toContain(secret.slice(0, 8));
      }
    }
  });

  it("the corpus leak scan actually exercises the file (sanity: the ledger is non-empty and human-readable JSON lines)", () => {
    emitAndPersist(ledgerPath, {
      policyHash: "policy-corpus-test",
      class: "secret",
      boundary: "outbound",
      verdict: "block",
      detectorVersion: "detector-1.0.0",
      content: SEEDED_SENSITIVE_STRINGS[0]!,
    });

    const rawBytes = readFileSync(ledgerPath, "utf8");
    expect(rawBytes.length).toBeGreaterThan(0);
    const lines = rawBytes.trim().split("\n");
    expect(lines).toHaveLength(1);
    const parsed = JSON.parse(lines[0]!);
    expect(parsed).toHaveProperty("span_hash");
    expect(parsed).not.toHaveProperty("content");
    expect(parsed).not.toHaveProperty("text");
    expect(parsed).not.toHaveProperty("span");
  });
});
