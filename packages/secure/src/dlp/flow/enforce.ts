// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// F-074 SEC-US-008 — flow policy matrix enforcement, the DLP core.
//
// enforceFlow() is the single boundary-enforcement entry point: it classifies
// outbound content (SEC-US-007 detector), resolves each detected class against
// the boundary through the ONE unified policy engine (SEC-US-009), applies the
// resolved action (tokenize via the SEC-US-010 vault, redact in place, or block
// the whole flow), and emits a content-free, hash-linked verdict per class via
// the SEC-US-012 attest chain. No second policy system — evaluation always
// routes through the unified engine's evaluate().

import { emitVerdictEvent } from "../attest/chain.js";
import { canonicalize, sha256Hex } from "../attest/hash.js";
import { emitAndPersist, readLedger } from "../attest/store.js";
import type { VerdictChainRecord } from "../attest/types.js";
import { defaultEngine } from "../detect/default-engine.js";
import type { DetectionMatch, Detector } from "../detect/types.js";
import { compilePolicy } from "../policy/compile.js";
import { CONSTITUTION } from "../policy/constitution.js";
import { evaluate, makeUnifiedPolicy } from "../policy/engine.js";
import type { FlowVerdictResult } from "../policy/engine.js";
import { maxVerdict } from "../policy/lattice.js";
import type { CompiledPolicy, FlowVerdict } from "../policy/types.js";
import { createVault } from "../tokenize/vault.js";
import type { SessionVault } from "../tokenize/vault.js";
import { EMPTY_POLICY } from "../../policy/load-policy.js";

const VENDOR_PREFIX = "vendor:";
const VENDOR_EXTERNAL = "vendor:external";

/** The out-of-the-box constitutional flow policy — CHARTER floors, nothing added. */
export function defaultFlowPolicy(): CompiledPolicy {
  return compilePolicy([CONSTITUTION]);
}

/**
 * Resolve one boundary x class cell through the unified engine. For a concrete
 * per-vendor boundary (vendor:openai, vendor:anthropic, …) the constitutional
 * vendor:external floor is inherited — the same rule compilePolicy enforces at
 * compile time, applied here at evaluation time so an undeclared vendor cannot
 * dodge the external-vendor floor. Both lookups go through evaluate(); the
 * flow layer only combines them with the tighten-only lattice (never a second
 * matrix implementation).
 */
export function resolveFlowVerdict(policy: CompiledPolicy, boundary: string, cls: string): FlowVerdict {
  const unified = makeUnifiedPolicy(policy, EMPTY_POLICY, []);
  const primary = evaluate(unified, { kind: "flow", boundary, class: cls }) as FlowVerdictResult;
  if (boundary.startsWith(VENDOR_PREFIX) && boundary !== VENDOR_EXTERNAL) {
    const ext = evaluate(unified, { kind: "flow", boundary: VENDOR_EXTERNAL, class: cls }) as FlowVerdictResult;
    return maxVerdict(primary.verdict, ext.verdict);
  }
  return primary.verdict;
}

/** The applied enforcement action; mirrors the verdict lattice with "pass" for allow. */
export type FlowAction = "pass" | "tokenize" | "redact" | "block";

/** Per-class enforcement decision at a boundary. Content-free (span_hash only). */
export type FlowClassDecision = {
  readonly class: string;
  readonly detector: string;
  readonly verdict: FlowVerdict;
  readonly span_hash: string;
};

export type FlowEnforcementResult = {
  readonly boundary: string;
  /** false when any detected class blocked — the whole flow is prevented. */
  readonly allowed: boolean;
  /** the strongest action across all detected classes. */
  readonly action: FlowAction;
  /** transformed content; null when the flow is blocked (nothing may cross). */
  readonly output: string | null;
  readonly decisions: readonly FlowClassDecision[];
  /** content-free verdict records emitted for this flow (one per detected class span). */
  readonly events: readonly VerdictChainRecord[];
};

export type EnforceFlowOptions = {
  /** classification plugin; defaults to the SEC-US-007 offline pattern engine. */
  readonly detector?: Detector;
  /** reversible-tokenization vault (SEC-US-010); one is created lazily if omitted. */
  readonly vault?: SessionVault;
  /** hash of the governing policy for the verdict record; defaults to a hash of the matrix. */
  readonly policyHash?: string;
  /** when set, verdict events are appended to this hash-chained JSONL ledger on disk. */
  readonly ledgerPath?: string;
};

function verdictToAction(v: FlowVerdict): FlowAction {
  return v === "allow" ? "pass" : v;
}

/**
 * Classify `content`, resolve every detected class against `boundary`, apply
 * the resolved actions, and emit a content-free verdict per class.
 */
export function enforceFlow(
  content: string,
  boundary: string,
  policy: CompiledPolicy,
  options?: EnforceFlowOptions,
): FlowEnforcementResult {
  const detector = options?.detector ?? defaultEngine;
  const detection = detector.detect(content);
  const matches = detection.matches;

  if (matches.length === 0) {
    return { boundary, allowed: true, action: "pass", output: content, decisions: [], events: [] };
  }

  const policyHash = options?.policyHash ?? sha256Hex(canonicalize(policy.matrix));

  const decisions: FlowClassDecision[] = matches.map((m) => ({
    class: m.class,
    detector: m.detector,
    verdict: resolveFlowVerdict(policy, boundary, m.class),
    span_hash: m.span_hash,
  }));

  const strongest = decisions.reduce<FlowVerdict>(
    (acc, d) => maxVerdict(acc, d.verdict),
    "allow",
  );
  const blocked = strongest === "block";

  const events = emitEvents(content, boundary, matches, decisions, detection.version, policyHash, options?.ledgerPath);

  const output = blocked ? null : applyTransforms(content, matches, decisions, options?.vault);

  return {
    boundary,
    allowed: !blocked,
    action: verdictToAction(strongest),
    output,
    decisions,
    events,
  };
}

function emitEvents(
  content: string,
  boundary: string,
  matches: readonly DetectionMatch[],
  decisions: readonly FlowClassDecision[],
  detectorVersion: string,
  policyHash: string,
  ledgerPath?: string,
): VerdictChainRecord[] {
  const emitted: VerdictChainRecord[] = [];
  // In-memory chain seeded from the ledger tail so records link continuously.
  let chain: VerdictChainRecord[] = ledgerPath ? readLedger(ledgerPath) : [];
  for (let i = 0; i < matches.length; i++) {
    const m = matches[i]!;
    const input = {
      policyHash,
      class: m.class,
      boundary,
      verdict: decisions[i]!.verdict,
      detectorVersion,
      content: content.slice(m.start, m.end),
    };
    const rec = ledgerPath ? emitAndPersist(ledgerPath, input) : emitVerdictEvent(chain, input);
    chain = [...chain, rec];
    emitted.push(rec);
  }
  return emitted;
}

function applyTransforms(
  content: string,
  matches: readonly DetectionMatch[],
  decisions: readonly FlowClassDecision[],
  suppliedVault?: SessionVault,
): string {
  const ordered = matches
    .map((m, i) => ({ m, verdict: decisions[i]!.verdict }))
    .sort((a, b) => a.m.start - b.m.start);

  let vault = suppliedVault;
  let out = "";
  let cursor = 0;
  for (const { m, verdict } of ordered) {
    if (m.start < cursor) continue; // defensive overlap guard
    out += content.slice(cursor, m.start);
    const span = content.slice(m.start, m.end);
    if (verdict === "tokenize") {
      vault ??= createVault();
      out += vault.add(m.class, span);
    } else if (verdict === "redact") {
      out += `[REDACTED:${m.class}]`;
    } else {
      out += span; // allow (block never reaches here — the flow returns null)
    }
    cursor = m.end;
  }
  out += content.slice(cursor);
  return out;
}
