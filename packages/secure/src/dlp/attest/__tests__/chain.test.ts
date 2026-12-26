// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";

import { GENESIS_HASH, recordHash } from "../hash.js";
import { emitVerdictEvent, LedgerIntegrityError, verifyChain } from "../chain.js";
import type { VerdictChainRecord, VerdictEventInput } from "../types.js";

const baseInput: VerdictEventInput = {
  policyHash: "policy-abc123",
  class: "secret",
  boundary: "outbound",
  verdict: "block",
  detectorVersion: "detector-1.0.0",
  content: "sk-live-super-secret-token-do-not-log",
  ts: "2026-07-19T00:00:00.000Z",
};

describe("verdict chain — emit + verify", () => {
  it("emits a record with every required field, content-free", () => {
    const record = emitVerdictEvent([], baseInput);
    expect(record.policy_hash).toBe("policy-abc123");
    expect(record.class).toBe("secret");
    expect(record.boundary).toBe("outbound");
    expect(record.verdict).toBe("block");
    expect(record.detector_version).toBe("detector-1.0.0");
    expect(record.ts).toBe("2026-07-19T00:00:00.000Z");
    expect(typeof record.span_hash).toBe("string");
    expect(record.span_hash).toHaveLength(64);
    expect(record.prev_hash).toBe(GENESIS_HASH);
    expect(record.hash).toHaveLength(64);
    // No field on the record carries the raw content.
    expect(Object.values(record)).not.toContain(baseInput.content);
  });

  it("first record links to GENESIS_HASH; each subsequent record links to the prior hash", () => {
    const first = emitVerdictEvent([], baseInput);
    const second = emitVerdictEvent([first], { ...baseInput, class: "pii", verdict: "redact" });
    const third = emitVerdictEvent([first, second], { ...baseInput, class: "pii", verdict: "tokenize" });

    expect(first.prev_hash).toBe(GENESIS_HASH);
    expect(second.prev_hash).toBe(first.hash);
    expect(third.prev_hash).toBe(second.hash);
  });

  it("hash is deterministic — recomputing from the same body yields the same hash", () => {
    const record = emitVerdictEvent([], baseInput);
    const { hash, ...body } = record;
    expect(recordHash(body)).toBe(hash);
  });

  it("verifyChain green-cases: empty chain and a valid multi-record chain both verify", () => {
    expect(verifyChain([])).toBe(0);

    const first = emitVerdictEvent([], baseInput);
    const second = emitVerdictEvent([first], baseInput);
    const third = emitVerdictEvent([first, second], baseInput);
    expect(verifyChain([first, second, third])).toBe(3);
  });

  it("tamper-flip: mutating any field on a stored record breaks verification at that record", () => {
    const first = emitVerdictEvent([], baseInput);
    const second = emitVerdictEvent([first], baseInput);
    const third = emitVerdictEvent([first, second], baseInput);
    const chain: VerdictChainRecord[] = [first, second, third];

    // Flip the verdict on the middle record without recomputing its hash —
    // exactly what an attacker editing the ledger file by hand would do.
    const tampered: VerdictChainRecord[] = [
      chain[0]!,
      { ...chain[1]!, verdict: "allow" },
      chain[2]!,
    ];

    expect(() => verifyChain(tampered)).toThrow(LedgerIntegrityError);
    expect(() => verifyChain(tampered)).toThrow(/tampered/);
  });

  it("tamper-flip: reordering records breaks the prev_hash link", () => {
    const first = emitVerdictEvent([], baseInput);
    const second = emitVerdictEvent([first], baseInput);
    const reordered: VerdictChainRecord[] = [second, first];

    expect(() => verifyChain(reordered)).toThrow(LedgerIntegrityError);
    expect(() => verifyChain(reordered)).toThrow(/prev_hash/);
  });

  it("tamper-flip: deleting a middle record breaks the chain at the next surviving record", () => {
    const first = emitVerdictEvent([], baseInput);
    const second = emitVerdictEvent([first], baseInput);
    const third = emitVerdictEvent([first, second], baseInput);
    const withDeletion: VerdictChainRecord[] = [first, third];

    expect(() => verifyChain(withDeletion)).toThrow(LedgerIntegrityError);
  });

  it("refuses to append onto an already-broken chain", () => {
    const first = emitVerdictEvent([], baseInput);
    const second = emitVerdictEvent([first], baseInput);
    const tampered: VerdictChainRecord[] = [{ ...first, verdict: "allow" }, second];

    expect(() => emitVerdictEvent(tampered, baseInput)).toThrow(LedgerIntegrityError);
  });
});
