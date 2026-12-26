// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { afterEach, beforeEach, describe, expect, it } from "vitest"

import { GENESIS_HASH } from "../../dlp/attest/hash.js"
import {
  appendLedger,
  DefendLedgerError,
  ledgerHead,
  ledgerPath,
  readLedger,
  recoverLedger,
  verifyLedger
} from "../ledger.js"
import { DefendFileError } from "../files.js"
import { DEFEND_DIR } from "../types.js"
import type { LedgerEvent } from "../types.js"

let root = ""

beforeEach((): void => {
  root = mkdtempSync(join(tmpdir(), "nomark-defend-"))
})

afterEach((): void => {
  rmSync(root, { recursive: true, force: true })
})

const event = (n: number): LedgerEvent => ({
  type: "gate-decision",
  subject: `intent-${n}`,
  data: { outcome: "run", round: n, approved: false, note: null },
  ts: `2026-12-01T00:00:0${n}.000Z`
})

const appendThree = (): void => {
  for (const n of [1, 2, 3]) appendLedger(root, event(n))
}

const lines = (): string[] => readFileSync(ledgerPath(root), "utf8").split("\n").filter((l) => l !== "")

const writeLines = (next: readonly string[]): void => {
  mkdirSync(dirname(ledgerPath(root)), { recursive: true })
  writeFileSync(ledgerPath(root), next.map((l) => `${l}\n`).join(""))
}

describe("decision ledger: append and verify", () => {
  it("reads an absent ledger as empty, with the genesis head", () => {
    expect(readLedger(root)).toEqual([])
    expect(ledgerHead([])).toEqual({ count: 0, head: GENESIS_HASH })
  })

  it("round-trips: appended records read back and verify", () => {
    appendThree()
    const records = readLedger(root)
    expect(records).toHaveLength(3)
    expect(verifyLedger(records)).toBe(3)
    expect(records[0]?.prev_hash).toBe(GENESIS_HASH)
    expect(records[1]?.prev_hash).toBe(records[0]?.hash)
    expect(records[2]?.subject).toBe("intent-3")
    expect(records[2]?.data).toEqual({ outcome: "run", round: 3, approved: false, note: null })
    expect(ledgerHead(records)).toEqual({ count: 3, head: records[2]?.hash })
    expect(lines()).toHaveLength(3)
  })

  it("defaults ts when the event has none", () => {
    const rec = appendLedger(root, { type: "signal", subject: "rule-x", data: {} })
    expect(Number.isNaN(Date.parse(rec.ts))).toBe(false)
  })

  it("creates the directory 0700 and the file 0600", () => {
    appendLedger(root, event(1))
    expect(ledgerPath(root)).toBe(join(root, ".nomark/private/defend/ledger.jsonl"))
    expect(statSync(ledgerPath(root)).mode & 0o777).toBe(0o600)
    expect(statSync(dirname(ledgerPath(root))).mode & 0o777).toBe(0o700)
  })

  it("detects a flipped field at the record that was changed", () => {
    appendThree()
    const raw = lines()
    const second = JSON.parse(raw[1] ?? "") as Record<string, unknown>
    writeLines([raw[0] ?? "", JSON.stringify({ ...second, subject: "intent-9" }), raw[2] ?? ""])
    expect(() => verifyLedger(readLedger(root))).toThrow(/record 2\b/)
  })

  it("detects a deleted middle line", () => {
    appendThree()
    const raw = lines()
    writeLines([raw[0] ?? "", raw[2] ?? ""])
    expect(() => verifyLedger(readLedger(root))).toThrow(/record 2\b/)
  })

  it("detects reordered records", () => {
    appendThree()
    const raw = lines()
    writeLines([raw[1] ?? "", raw[0] ?? "", raw[2] ?? ""])
    expect(() => verifyLedger(readLedger(root))).toThrow(/record 1\b/)
  })

  it("LIMITATION: a truncated tail still verifies (the chain alone cannot see records cut off the end)", () => {
    appendThree()
    writeLines(lines().slice(0, 2))
    expect(verifyLedger(readLedger(root))).toBe(2)
  })

  it("reads strictly: a non-JSON line or a missing field names the 1-based line", () => {
    appendThree()
    const raw = lines()
    writeLines([raw[0] ?? "", "not json", raw[2] ?? ""])
    expect(() => readLedger(root)).toThrow(DefendLedgerError)
    expect(() => readLedger(root)).toThrow(/line 2\b/)
    const third = JSON.parse(raw[2] ?? "") as Record<string, unknown>
    const { prev_hash: _drop, ...noPrev } = third
    writeLines([raw[0] ?? "", raw[1] ?? "", JSON.stringify(noPrev)])
    expect(() => readLedger(root)).toThrow(/line 3\b/)
  })

  it("appends on a new line when the last record lacks its newline, so a ledger that verified still verifies", () => {
    appendLedger(root, event(1))
    appendLedger(root, event(2))
    const p = ledgerPath(root)
    writeFileSync(p, readFileSync(p, "utf8").replace(/\n$/, ""))
    expect(verifyLedger(readLedger(root))).toBe(2)
    appendLedger(root, event(3))
    expect(verifyLedger(readLedger(root))).toBe(3)
    expect(readFileSync(p, "utf8").endsWith("}\n")).toBe(true)
  })

  it("still refuses an unterminated last line that is not JSON, and leaves the file byte-identical", () => {
    appendLedger(root, event(1))
    const p = ledgerPath(root)
    writeFileSync(p, `${readFileSync(p, "utf8")}{"type":`)
    const before = readFileSync(p)
    expect(() => appendLedger(root, event(2))).toThrow(/line 2: not JSON/)
    expect(readFileSync(p).equals(before)).toBe(true)
  })

  it("reads nothing through a linked defender directory and creates nothing", () => {
    const outside = mkdtempSync(join(tmpdir(), "nomark-defend-"))
    try {
      appendLedger(outside, event(1))
      mkdirSync(join(root, ".nomark/private"), { recursive: true })
      symlinkSync(join(outside, DEFEND_DIR), join(root, DEFEND_DIR))
      expect(() => readLedger(root)).toThrow(new DefendFileError(`${DEFEND_DIR} is a symbolic link or not a directory; the defender will not write through it`))
      expect(() => recoverLedger(root, new Date("2026-12-02T00:00:00.000Z"))).toThrow(DefendFileError)
      expect(readdirSync(join(outside, DEFEND_DIR))).toEqual(["ledger.jsonl"])
    } finally {
      rmSync(outside, { recursive: true, force: true })
    }
  })

  it("reads an absent ledger without creating any directory", () => {
    expect(readLedger(root)).toEqual([])
    expect(readdirSync(root)).toEqual([])
  })

  it("refuses to append to a broken chain and leaves the file byte-identical", () => {
    appendThree()
    const raw = lines()
    writeLines([raw[0] ?? "", raw[2] ?? ""])
    const before = readFileSync(ledgerPath(root))
    expect(() => appendLedger(root, event(4))).toThrow(DefendLedgerError)
    expect(readFileSync(ledgerPath(root)).equals(before)).toBe(true)
  })
})

describe("decision ledger: the content-free guard", () => {
  const bad: readonly (readonly [string, unknown])[] = [
    ["a multi-line data string", { ...event(1), data: { line: "first\nsecond" } }],
    ["a carriage return in a data string", { ...event(1), data: { line: "first\rsecond" } }],
    ["a 257-character data string", { ...event(1), data: { body: "x".repeat(257) } }],
    ["an object-valued data field", { ...event(1), data: { nested: { a: 1 } } }],
    ["an array-valued data field", { ...event(1), data: { list: [1, 2] } }],
    ["a non-finite number", { ...event(1), data: { n: Number.NaN } }],
    ["an unknown type", { ...event(1), type: "log-line" }],
    ["an empty subject", { ...event(1), subject: "" }],
    ["a multi-line subject", { ...event(1), subject: "a\nb" }],
    ["a 129-character subject", { ...event(1), subject: "s".repeat(129) }],
    ["a multi-line data key", { ...event(1), data: { "a\nb": 1 } }],
    ["a ts that is not a date", { ...event(1), ts: "yesterday" }],
    ["data that is not an object", { ...event(1), data: "file body" }]
  ]

  it.each(bad)("rejects %s and writes nothing", (_name, ev) => {
    expect(() => appendLedger(root, ev as LedgerEvent)).toThrow(DefendLedgerError)
    expect(existsSync(ledgerPath(root))).toBe(false)
  })

  it("rejects without touching an existing ledger", () => {
    appendThree()
    const before = readFileSync(ledgerPath(root))
    expect(() => appendLedger(root, { ...event(4), data: { body: "x".repeat(257) } })).toThrow(DefendLedgerError)
    expect(readFileSync(ledgerPath(root)).equals(before)).toBe(true)
  })

  it("accepts a 256-character data string and a 128-character subject", () => {
    expect(() => appendLedger(root, { ...event(1), subject: "s".repeat(128), data: { body: "x".repeat(256) } })).not.toThrow()
  })
})

describe("decision ledger: recovery", () => {
  const now = new Date("2026-12-02T03:04:05.678Z")

  it("sets a broken ledger aside, keeps the valid prefix count, and starts a chain that verifies", () => {
    appendThree()
    const raw = lines()
    const validHead = (JSON.parse(raw[1] ?? "") as { hash: string }).hash
    const third = JSON.parse(raw[2] ?? "") as Record<string, unknown>
    writeLines([raw[0] ?? "", raw[1] ?? "", JSON.stringify({ ...third, subject: "tampered" })])
    const brokenBytes = readFileSync(ledgerPath(root))

    const result = recoverLedger(root, now)

    expect(result).toEqual({ setAside: "ledger.broken-20261202T030405Z.jsonl", kept: 2, anchoredTo: validHead })
    const asidePath = join(dirname(ledgerPath(root)), result.setAside)
    expect(readFileSync(asidePath).equals(brokenBytes)).toBe(true)
    const fresh = readLedger(root)
    expect(verifyLedger(fresh)).toBe(1)
    expect(fresh[0]).toMatchObject({
      type: "recovery",
      subject: "ledger",
      data: { prior_head: validHead, prior_valid_count: 2, set_aside: result.setAside },
      ts: now.toISOString(),
      prev_hash: GENESIS_HASH
    })
    expect(statSync(ledgerPath(root)).mode & 0o777).toBe(0o600)
    appendLedger(root, event(4))
    expect(verifyLedger(readLedger(root))).toBe(2)
  })

  it("tolerates an unparseable line: the prefix ends there", () => {
    appendThree()
    const raw = lines()
    writeLines([raw[0] ?? "", "{not json", raw[2] ?? ""])
    const result = recoverLedger(root, now)
    expect(result.kept).toBe(1)
    expect(result.anchoredTo).toBe((JSON.parse(raw[0] ?? "") as { hash: string }).hash)
  })

  it("anchors to genesis when the first record is already broken", () => {
    writeLines(["garbage"])
    expect(recoverLedger(root, now)).toMatchObject({ kept: 0, anchoredTo: GENESIS_HASH })
  })

  it("throws on a healthy chain: nothing to recover", () => {
    appendThree()
    const before = readFileSync(ledgerPath(root))
    expect(() => recoverLedger(root, now)).toThrow(DefendLedgerError)
    expect(readFileSync(ledgerPath(root)).equals(before)).toBe(true)
    expect(readdirSync(dirname(ledgerPath(root)))).toEqual(["ledger.jsonl"])
  })

  it("throws when there is no ledger at all", () => {
    expect(() => recoverLedger(root, now)).toThrow(DefendLedgerError)
  })

  it("refuses to overwrite an earlier set-aside file with the same name", () => {
    writeLines(["garbage"])
    const aside = join(dirname(ledgerPath(root)), "ledger.broken-20261202T030405Z.jsonl")
    writeFileSync(aside, "earlier\n")
    expect(() => recoverLedger(root, now)).toThrow(DefendLedgerError)
    expect(readFileSync(aside, "utf8")).toBe("earlier\n")
    expect(readFileSync(ledgerPath(root), "utf8")).toBe("garbage\n")
  })
})
