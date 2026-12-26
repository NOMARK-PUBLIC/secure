// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// F-074 SEC-US-008 — flow policy matrix + boundary enforcement goldens.
//
// One golden per AI-loop boundary (model-context, memory, transcript,
// relay/brief, portfolio-sync, external-tool) plus the per-vendor model block
// — the AC2 flow-prevention proof. Every path is evaluated through the
// SEC-US-009 unified engine, tokenizes via the SEC-US-010 vault, and emits a
// content-free verdict via the SEC-US-012 chain.

import { rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import { compilePolicy } from "../../policy/compile.js";
import { CONSTITUTION } from "../../policy/constitution.js";
import type { CompiledPolicy, PolicyLevel } from "../../policy/types.js";
import { verifyChain } from "../../attest/chain.js";
import { createVault } from "../../tokenize/vault.js";
import { FLOW_BOUNDARIES, vendor } from "../boundaries.js";
import { defaultFlowPolicy, enforceFlow, resolveFlowVerdict } from "../enforce.js";

const EMAIL = "alice@example.com";
const CARD = "4111111111111111";
const EMP = "EMP-12345";

// An org level exercising the full action set across the AI-loop boundaries.
const orgLevel: PolicyLevel = {
  version: 1,
  level: "org",
  extends: "constitution",
  matrix: {
    "model-context": { pii: "tokenize" },
    memory: { pci: "block", pii: "redact" },
    transcript: { pii: "redact" },
    relay: { pii: "block" },
    "portfolio-sync": { pii: "redact" },
    "external-tool": { pci: "block", pii: "tokenize" },
  },
};

const policy: CompiledPolicy = compilePolicy([CONSTITUTION, orgLevel]);

const vaultRoot = join(tmpdir(), `sec-us-008-flow-${process.pid}`);
afterEach(() => {
  rmSync(vaultRoot, { recursive: true, force: true });
});

describe("resolveFlowVerdict — unified-engine lookup + vendor inheritance", () => {
  it("returns the compiled cell for a declared boundary", () => {
    expect(resolveFlowVerdict(policy, FLOW_BOUNDARIES.MODEL_CONTEXT, "pii")).toBe("tokenize");
  });

  it("defaults to allow for an undeclared cell", () => {
    expect(resolveFlowVerdict(policy, FLOW_BOUNDARIES.MEMORY, "public")).toBe("allow");
  });

  it("inherits the constitutional vendor:external floor for any concrete vendor", () => {
    // No vendor:openai cell is declared anywhere, yet pii must still block.
    expect(resolveFlowVerdict(policy, vendor("openai"), "pii")).toBe("block");
    expect(resolveFlowVerdict(policy, vendor("anthropic"), "pci")).toBe("block");
  });
});

describe("enforceFlow — per-boundary goldens", () => {
  it("model-context + pii -> tokenize (reversible placeholder)", () => {
    const vault = createVault({ root: vaultRoot });
    const r = enforceFlow(EMAIL, FLOW_BOUNDARIES.MODEL_CONTEXT, policy, { vault });
    expect(r.action).toBe("tokenize");
    expect(r.allowed).toBe(true);
    expect(r.output).not.toContain(EMAIL);
    expect(r.output).toMatch(/\[PII:pii:\d+\]/);
    expect(vault.resolve(r.output as string)).toBe(EMAIL);
    vault.teardown();
  });

  it("memory + pci -> block (flow prevented)", () => {
    const r = enforceFlow(`card ${CARD}`, FLOW_BOUNDARIES.MEMORY, policy);
    expect(r.action).toBe("block");
    expect(r.allowed).toBe(false);
    expect(r.output).toBeNull();
  });

  it("transcript + confidential -> redact (constitutional floor)", () => {
    const r = enforceFlow(`hi ${EMP}`, FLOW_BOUNDARIES.TRANSCRIPT, policy);
    expect(r.action).toBe("redact");
    expect(r.allowed).toBe(true);
    expect(r.output).toBe("hi [REDACTED:confidential]");
  });

  it("relay + pii -> block", () => {
    const r = enforceFlow(EMAIL, FLOW_BOUNDARIES.RELAY, policy);
    expect(r.action).toBe("block");
    expect(r.allowed).toBe(false);
  });

  it("portfolio-sync + pii -> redact", () => {
    const r = enforceFlow(`ping ${EMAIL}`, FLOW_BOUNDARIES.PORTFOLIO_SYNC, policy);
    expect(r.action).toBe("redact");
    expect(r.output).toBe("ping [REDACTED:pii]");
  });

  it("external-tool + pii -> tokenize; + pci -> block", () => {
    const vault = createVault({ root: vaultRoot });
    const tok = enforceFlow(EMAIL, FLOW_BOUNDARIES.EXTERNAL_TOOL, policy, { vault });
    expect(tok.action).toBe("tokenize");
    vault.teardown();
    const blk = enforceFlow(`pay ${CARD}`, FLOW_BOUNDARIES.EXTERNAL_TOOL, policy);
    expect(blk.action).toBe("block");
    expect(blk.allowed).toBe(false);
  });

  it("benign content at any boundary -> pass, unchanged, no events", () => {
    const r = enforceFlow("just a normal sentence", FLOW_BOUNDARIES.MODEL_CONTEXT, policy);
    expect(r.action).toBe("pass");
    expect(r.allowed).toBe(true);
    expect(r.output).toBe("just a normal sentence");
    expect(r.events).toHaveLength(0);
  });
});

describe("AC2 — pii -> vendor:openai = block proves the flow is PREVENTED", () => {
  it("blocks the flow and logs a content-free, hash-verifiable event", () => {
    const r = enforceFlow(`send ${EMAIL} to the model`, vendor("openai"), defaultFlowPolicy());
    // Flow prevented.
    expect(r.allowed).toBe(false);
    expect(r.action).toBe("block");
    expect(r.output).toBeNull();
    // Event logged.
    expect(r.events.length).toBeGreaterThanOrEqual(1);
    const ev = r.events[0]!;
    expect(ev.boundary).toBe("vendor:openai");
    expect(ev.class).toBe("pii");
    expect(ev.verdict).toBe("block");
    // Content-free: the raw email never enters the record.
    expect(JSON.stringify(r.events)).not.toContain(EMAIL);
    expect(ev.span_hash).toMatch(/^[0-9a-f]{64}$/);
    // Chain hash-verifies end to end.
    expect(verifyChain(r.events)).toBe(r.events.length);
  });

  it("persists the verdict chain when a ledger path is supplied", () => {
    const ledgerPath = join(vaultRoot, "verdicts.jsonl");
    const r1 = enforceFlow(EMAIL, vendor("openai"), defaultFlowPolicy(), { ledgerPath });
    const r2 = enforceFlow(CARD, vendor("openai"), defaultFlowPolicy(), { ledgerPath });
    expect(r1.events).toHaveLength(1);
    expect(r2.events).toHaveLength(1);
    // Second write links onto the first — a single continuous chain on disk.
    expect(r2.events[0]!.prev_hash).toBe(r1.events[0]!.hash);
  });
});
