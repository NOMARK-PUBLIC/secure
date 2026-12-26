// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Attestable verdict chain (lite) — SEC-US-012.
//
// Every DLP verdict emits a hash-linked, content-free event. The chain
// reuses the hash-chain invariant from packages/method/chains/ledger/chain_ledger.py
// (canonical JSON, sha256(record minus its own hash), prev_hash links each
// record to the verified tail). Content never enters a record — only
// `span_hash`, a hash of the sensitive span. P5 (`nomark-secure verify`)
// consumes these chains for receipt-verifiable attestation.

/** Tighten-only verdict lattice (PRD Data Guard decision, 2026-07-18): allow < tokenize < redact < block. */
export type DlpVerdict = "allow" | "tokenize" | "redact" | "block";

/** Caller-supplied input for one verdict event. `content` is hashed immediately and never persisted. */
export type VerdictEventInput = {
  /** Hash of the policy that produced this verdict — never the policy body itself. */
  readonly policyHash: string;
  /** DLP classification class (e.g. "secret", "pii"). */
  readonly class: string;
  /** Enforcement boundary (e.g. "outbound", "memory-write", "relay"). */
  readonly boundary: string;
  readonly verdict: DlpVerdict;
  readonly detectorVersion: string;
  /** The sensitive span itself — hashed via span_hash, never stored raw. */
  readonly content: string;
  /** ISO-8601 timestamp; defaults to now. */
  readonly ts?: string;
};

/** The content-free, hash-linked record persisted to the chain. */
export type VerdictChainRecord = {
  readonly policy_hash: string;
  readonly class: string;
  readonly boundary: string;
  readonly verdict: DlpVerdict;
  readonly detector_version: string;
  readonly span_hash: string;
  readonly ts: string;
  readonly prev_hash: string;
  readonly hash: string;
};
