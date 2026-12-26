// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// The defender's decision ledger: one hash-chained JSON line per gate decision,
// approval, worker result, retest, signal, rotation or recovery.
//
// Intent: every decision the defender takes is appended as a content-free record
// linked to the one before it, so a later reader can walk the chain and see that
// no record in the middle was edited, removed, inserted or reordered.
// Failure Mode: a record that does not link, or whose stored hash differs from its
// recomputed hash, is a DefendLedgerError naming the record; a line that is not
// JSON or lacks a field names the line. A broken chain is never extended: append
// refuses, and only recoverLedger moves the broken file aside and starts anew. A chain
// that verifies but whose last record lacks its newline is extended on a new line, so it
// still verifies. A linked or non-directory component of the defender directory is a
// DefendFileError on every read, recovery included, exactly as on a write.
// Validation: pnpm exec vitest run src/defend/__tests__/ledger.test.ts.
// Trust Boundary: the ledger file is read back as untrusted input, reached only through
// a defender directory whose components are real directories (checkDefendDir), opened through
// files.ts (no link followed, no special file, bounded size), and checked field by field. Events from callers pass the content-free guard before any write:
// a known type, a short single-line subject, and data that holds only short
// single-line strings, finite numbers, booleans and null under short single-line
// keys. A log line or a file body cannot be pushed through it.
// Invariants: the chain is UNKEYED. It shows partial edits and reordering, but
// anyone who can write the file can recompute every hash, and records cut off the
// end are not detected by the chain alone (compare against an anchor held
// elsewhere for that). It is a record of decisions, not proof against a local
// adversary. The directory is created 0700 and the file 0600.

import { existsSync, renameSync } from "node:fs"
import { dirname, join } from "node:path"

import { GENESIS_HASH, recordHash } from "../dlp/attest/hash.js"
import { DefendFileError, appendOwn, checkDefendDir, ensureDefendDir, readOwn } from "./files.js"
import { DEFEND_DIR, LEDGER_FILENAME } from "./types.js"
import type { LedgerEvent, LedgerEventType, LedgerRecord } from "./types.js"

export class DefendLedgerError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "DefendLedgerError"
  }
}

const EVENT_TYPES: Readonly<Record<LedgerEventType, true>> = {
  "gate-decision": true,
  approval: true,
  "approval-consumed": true,
  "worker-result": true,
  retest: true,
  signal: true,
  rotation: true,
  recovery: true
}

const RECORD_FIELDS = ["type", "subject", "data", "ts", "prev_hash", "hash"] as const
const MAX_SUBJECT = 128
const MAX_DATA_STRING = 256
const MAX_KEY = 64
const MAX_KEYS = 32
const MAX_TS = 64

export function ledgerPath(root: string): string {
  return join(root, DEFEND_DIR, LEDGER_FILENAME)
}

const MAX_LEDGER_BYTES = 64 * 1024 * 1024

/**
 * The ledger's text, null when it does not exist yet. A linked defender directory is a DefendFileError, as for a write;
 * a link, a special file or an oversize file at the ledger's own name is a ledger that cannot be used.
 */
function ledgerText(root: string): string | null {
  checkDefendDir(root)
  try {
    return readOwn(ledgerPath(root), MAX_LEDGER_BYTES, "the decision ledger")
  } catch (err) {
    throw err instanceof DefendFileError ? new DefendLedgerError(err.message) : err
  }
}

function linesOf(text: string | null): string[] {
  if (text === null) return []
  const lines = text.split("\n")
  if (lines[lines.length - 1] === "") lines.pop()
  return lines
}

function parseLine(line: string, lineNo: number): LedgerRecord {
  let parsed: unknown
  try {
    parsed = JSON.parse(line)
  } catch {
    throw new DefendLedgerError(`line ${lineNo}: not JSON`)
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new DefendLedgerError(`line ${lineNo}: not a JSON object`)
  }
  for (const field of RECORD_FIELDS) {
    if (!(field in parsed)) throw new DefendLedgerError(`line ${lineNo}: missing field '${field}'`)
  }
  return parsed as LedgerRecord
}

function checkLink(record: LedgerRecord, expectedPrev: string, recordNo: number): void {
  if (record.prev_hash !== expectedPrev) {
    throw new DefendLedgerError(
      `record ${recordNo}: prev_hash does not match the prior record's hash (record inserted, removed or reordered)`
    )
  }
  if (record.hash !== recordHash(record as unknown as Record<string, unknown>)) {
    throw new DefendLedgerError(`record ${recordNo}: stored hash differs from the recomputed hash (record edited)`)
  }
}

function parseText(text: string | null): LedgerRecord[] {
  return linesOf(text).map((line, i) => parseLine(line, i + 1))
}

export function readLedger(root: string): LedgerRecord[] {
  return parseText(ledgerText(root))
}

export function verifyLedger(records: readonly LedgerRecord[]): number {
  let expectedPrev = GENESIS_HASH
  records.forEach((record, i) => {
    checkLink(record, expectedPrev, i + 1)
    expectedPrev = record.hash
  })
  return records.length
}

export function ledgerHead(records: readonly LedgerRecord[]): { readonly count: number; readonly head: string } {
  return { count: records.length, head: records[records.length - 1]?.hash ?? GENESIS_HASH }
}

function isSingleLine(value: unknown, max: number): value is string {
  return typeof value === "string" && value.length <= max && !value.includes("\n") && !value.includes("\r")
}

function validateEvent(event: LedgerEvent): void {
  const e = event as unknown as Record<string, unknown>
  if (typeof e.type !== "string" || !Object.hasOwn(EVENT_TYPES, e.type)) {
    throw new DefendLedgerError("event rejected: unknown type")
  }
  if (!isSingleLine(e.subject, MAX_SUBJECT) || e.subject === "") {
    throw new DefendLedgerError(`event rejected: subject must be a non-empty single line of at most ${MAX_SUBJECT} characters`)
  }
  if (e.ts !== undefined && (!isSingleLine(e.ts, MAX_TS) || Number.isNaN(Date.parse(e.ts)))) {
    throw new DefendLedgerError("event rejected: ts must be a date string")
  }
  const data = e.data
  if (data === null || typeof data !== "object" || Array.isArray(data)) {
    throw new DefendLedgerError("event rejected: data must be an object")
  }
  const entries = Object.entries(data)
  if (entries.length > MAX_KEYS) throw new DefendLedgerError(`event rejected: data has more than ${MAX_KEYS} keys`)
  for (const [key, value] of entries) {
    if (!isSingleLine(key, MAX_KEY) || key === "") {
      throw new DefendLedgerError(`event rejected: a data key is not a non-empty single line of at most ${MAX_KEY} characters`)
    }
    const ok =
      value === null ||
      typeof value === "boolean" ||
      (typeof value === "number" && Number.isFinite(value)) ||
      isSingleLine(value, MAX_DATA_STRING)
    if (!ok) {
      throw new DefendLedgerError(
        `event rejected: data '${key}' must be null, a boolean, a finite number or a single-line string of at most ${MAX_DATA_STRING} characters`
      )
    }
  }
}

export function appendLedger(root: string, event: LedgerEvent): LedgerRecord {
  validateEvent(event)
  const text = ledgerText(root)
  const records = parseText(text)
  verifyLedger(records)
  // The last record verified without its newline; the new one must not run on into it.
  const separator = text !== null && text !== "" && !text.endsWith("\n") ? "\n" : ""
  const body = {
    type: event.type,
    subject: event.subject,
    data: { ...event.data },
    ts: event.ts ?? new Date().toISOString(),
    prev_hash: ledgerHead(records).head
  }
  const record: LedgerRecord = { ...body, hash: recordHash(body) }
  ensureDefendDir(root)
  appendOwn(ledgerPath(root), `${separator}${JSON.stringify(record)}\n`, "the decision ledger")
  return record
}

export function recoverLedger(
  root: string,
  now: Date
): { readonly setAside: string; readonly kept: number; readonly anchoredTo: string } {
  const path = ledgerPath(root)
  // A ledger that cannot even be read (a link, a special file, too large) is set aside whole.
  let lines: string[] | null
  try {
    lines = linesOf(ledgerText(root))
  } catch (err) {
    if (!(err instanceof DefendLedgerError)) throw err
    lines = null
  }
  let head = GENESIS_HASH
  let kept = 0
  for (const line of lines ?? []) {
    try {
      const record = parseLine(line, kept + 1)
      checkLink(record, head, kept + 1)
      head = record.hash
      kept++
    } catch {
      break
    }
  }
  if (lines !== null && kept === lines.length) throw new DefendLedgerError("ledger verifies: nothing to recover")
  const setAside = `ledger.broken-${now.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "")}.jsonl`
  const asidePath = join(dirname(path), setAside)
  if (existsSync(asidePath)) throw new DefendLedgerError(`${setAside} already exists: refusing to overwrite it`)
  renameSync(path, asidePath)
  appendLedger(root, {
    type: "recovery",
    subject: "ledger",
    data: { prior_head: head, prior_valid_count: kept, set_aside: setAside },
    ts: now.toISOString()
  })
  return { setAside, kept, anchoredTo: head }
}
