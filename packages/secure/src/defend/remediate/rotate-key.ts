// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// The rotate-memory-key worker: replaces the memory-integrity HMAC key.
//
// Intent: install a fresh key without the SessionStart verifier ever seeing a ledger and a
// key that disagree. The swap order is fixed: retire the old ledger, install the new key,
// install the new ledger, so every on-disk state this worker makes in between is "no ledger",
// which the verifier treats as inert. A ledger another writer creates under the old key is set
// aside by a check that is the last step before the new key is renamed in; a writer that takes
// no lock can still create one between that check and the rename, and it is set aside after
// the rename (a crash in that gap leaves it beside the new key until resume). Scheduled mode
// re-signs only content that verifies under the old key today and keeps the old key beside
// the retired ledger for audit. Exposure mode signs
// nothing, destroys the old key and leaves no ledger: content signed under a leaked key may
// be forged, and re-signing it would launder the forgery, so the owner re-attests by hand.
// Failure Mode: a refused precondition returns ok false and changes nothing on disk. Once the
// journal (.nomark/private/rotation.json) exists, a throw is a crash: it propagates, the
// journal stays, and only an explicit resume continues. A post-swap check that fails returns
// ok false and leaves the journal. ok means the swap is sound: the installed ledger verifies
// under the installed key. A recorded file that changed after staging is not re-signed and
// does not fail the swap; it is counted in `drifted`, and the verifier flags it until it is
// attested again. Resume never reinstalls the old key; it continues forward
// from staged files that verify, or stops, names the retired copy and the journal to delete
// after restoring by hand. A journal one step behind the disk (a crash between a step and the
// write that records it) is recognised from what is on disk: an installed key that verifies
// the staged ledger, or an installed ledger that begins with the journalled records. An empty
// or malformed journal with no staged file beside it is removed on resume, since the run then
// either changed nothing or had finished the swap; with a staged file beside it, or when what
// stands at the journal cannot be removed, resume stops and names the journal to delete. With no journal, a fresh rotation removes staged files left
// by an abandoned run before staging (refusing, by name, when it cannot): the staged key was
// never installed, and a staged ledger is either not installed or a second name of the
// installed one, so removing them never removes the installed key or ledger.
// Validation: pnpm exec vitest run src/defend/__tests__/rotate-key.test.ts, including the
// no-quarantine-window test that runs verifySurfaces at every stage in both modes.
// Trust Boundary: the journal, staged files and ledger lines are read back from disk and are
// untrusted. The journal must have exactly the expected shape, and its retired_dir must name
// a timestamp directory under .nomark/private/retired. A staged ledger is installed only if it
// verifies under the staged key with the journalled count and head. Recorded surface files are
// read through readBounded (a link is followed, as attest and the verifier follow it; no FIFO,
// device or directory is opened; at most 64 MiB); one that is not a regular file counts as
// changed. The journal and the staged key are read the same way without following a link. The
// private directory, key, ledger and retired directory must be real directories and regular
// files or the run is refused, and a staged ledger that is not a regular file is not read. No
// directory between the estate root and the retired directory may be a symbolic link, since a
// link there would carry every path below it outside the estate; this holds for a direct call
// too, not only under the defender's state lock. The
// memory module then reads key and ledger by path, so a swap between that check and the read
// is not stopped. New files are created O_EXCL with mode 0600. NOMARK_MEMORY_KEY or
// NOMARK_MEMORY_LEDGER refuse the run, because the verifier would then read a different key or
// ledger than the one rotated.
// Invariants: no field of the result, journal or detail holds key material; heads are record
// hashes. The retired directory name is a timestamp, never derived from a key. Only content
// that matches its latest record under the old key at staging is signed under the new one: a
// file with no record is not given one, the trust ledger included, and nothing is signed
// after staging.
// Residual risk: the second writer appends without a lock. An append that lands inside the
// swap is moved aside (interloper) or absorbed if it verifies under the new key, but one that
// begins before the swap (reading the old key) and lands after the post-verify cannot be
// detected here; the next session start would then see a broken tail.

import { randomBytes } from "node:crypto"
import {
  chmodSync,
  closeSync,
  copyFileSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmdirSync,
  rmSync,
  writeFileSync,
} from "node:fs"
import type { Stats } from "node:fs"
import { dirname, join } from "node:path"
import { GENESIS_HASH, sha256Hex } from "../../memory/crypto.js"
import { KEY_FILENAME, memoryKeyPath, PRIVATE_DIR, readMemoryKey } from "../../memory/key.js"
import { buildMemoryRecord, LEDGER_FILENAME, memoryLedgerPath, readMemoryLedger, verifyMemoryChain } from "../../memory/ledger.js"
import type { MemoryLedgerRecord } from "../../memory/types.js"
import { readLedger } from "../../verify/ledger.js"
import { readBounded } from "../files.js"
import { resolveInside, ScopeError } from "../scope.js"

export type RotationMode = "scheduled" | "exposure"

export type RotationStage = "staged" | "ledger-retired" | "key-installed"

export type RotationResult = {
  readonly ok: boolean
  readonly mode: RotationMode
  readonly carried: number
  readonly old_count: number
  readonly old_head: string
  readonly new_head: string
  readonly retired_dir: string | null
  readonly interlopers: number
  /** Recorded files whose content no longer matches the installed ledger. They were not re-signed. */
  readonly drifted: number
  readonly old_key_retained: boolean
  readonly detail: string
}

export type RotationOptions = {
  readonly mode: RotationMode
  readonly now: Date
  readonly resume?: boolean
  readonly env?: Readonly<Record<string, string | undefined>>
  readonly onStage?: (stage: RotationStage) => void
}

type Journal = {
  readonly version: 1
  readonly mode: RotationMode
  readonly started: string
  readonly stage: RotationStage
  readonly old_count: number
  readonly old_head: string
  readonly new_count: number
  readonly new_head: string
  readonly retired_dir: string
}

const STAGED_KEY = ".rotation-new.key"
const STAGED_LEDGER = ".rotation-new.jsonl"
const STAGES: readonly unknown[] = ["staged", "ledger-retired", "key-installed"]
const JOURNAL_KEYS = "mode,new_count,new_head,old_count,old_head,retired_dir,stage,started,version"
const RETIRED_DIR_RE = /^\.nomark\/private\/retired\/\d{8}T\d{6}Z$/
const HEAD_RE = /^[0-9a-f]{64}$/
const MAX_TRIES = 3
const MAX_SURFACE_BYTES = 64 * 1024 * 1024
const MAX_SMALL_BYTES = 64 * 1024
const WAY_FORWARD = `restore from the retired copy by hand, then delete ${PRIVATE_DIR}/rotation.json; the next rotation removes the staged files`
const CANNOT_RESUME = `cannot resume; ${WAY_FORWARD}`

export function rotationJournalPath(root: string): string {
  return join(root, PRIVATE_DIR, "rotation.json")
}

function priv(root: string, name: string): string {
  return join(root, PRIVATE_DIR, name)
}

function errCode(e: unknown): unknown {
  return e instanceof Error && "code" in e ? e.code : undefined
}

function lstatOrNull(path: string): Stats | null {
  try {
    return lstatSync(path)
  } catch (e) {
    if (errCode(e) === "ENOENT" || errCode(e) === "ENOTDIR") return null
    throw e
  }
}

function fsyncDir(dir: string): void {
  const fd = openSync(dir, "r")
  try {
    fsyncSync(fd)
  } finally {
    closeSync(fd)
  }
}

function writeNew(path: string, data: string | Buffer): void {
  const fd = openSync(path, "wx", 0o600)
  let written = false
  try {
    writeFileSync(fd, data)
    fsyncSync(fd)
    written = true
  } finally {
    closeSync(fd)
    // A file that was not written in full must not stay: a later run would take it for a finished one.
    if (!written) rmSync(path, { force: true })
  }
}

function retire(src: string, dest: string): void {
  renameSync(src, dest)
  chmodSync(dest, 0o600)
  fsyncDir(dirname(src))
  fsyncDir(dirname(dest))
}

function interloperPath(retiredAbs: string): string {
  let n = 1
  while (lstatOrNull(join(retiredAbs, `interloper-${n}.jsonl`)) !== null) n++
  return join(retiredAbs, `interloper-${n}.jsonl`)
}

function removeDirIfEmpty(dir: string): void {
  try {
    rmdirSync(dir)
  } catch {
    // not empty or already gone: either way it is not ours to remove
  }
}

function advance(root: string, j: Journal, stage: RotationStage): Journal {
  const next: Journal = { ...j, stage }
  const path = rotationJournalPath(root)
  const tmp = `${path}.tmp`
  rmSync(tmp, { force: true })
  writeNew(tmp, `${JSON.stringify(next)}\n`)
  renameSync(tmp, path)
  fsyncDir(dirname(path))
  return next
}

function parseJournal(text: string): Journal | null {
  let v: unknown
  try {
    v = JSON.parse(text)
  } catch {
    return null
  }
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null
  const o = v as Record<string, unknown>
  const count = (x: unknown): boolean => typeof x === "number" && Number.isSafeInteger(x) && x >= 0
  const head = (x: unknown): boolean => typeof x === "string" && HEAD_RE.test(x)
  const ok =
    Object.keys(o).sort().join(",") === JOURNAL_KEYS &&
    o["version"] === 1 &&
    (o["mode"] === "scheduled" || o["mode"] === "exposure") &&
    typeof o["started"] === "string" &&
    STAGES.includes(o["stage"]) &&
    count(o["old_count"]) &&
    head(o["old_head"]) &&
    count(o["new_count"]) &&
    head(o["new_head"]) &&
    typeof o["retired_dir"] === "string" &&
    RETIRED_DIR_RE.test(o["retired_dir"])
  return ok ? (o as Journal) : null
}

function refused(mode: RotationMode, detail: string): RotationResult {
  return {
    ok: false,
    mode,
    carried: 0,
    old_count: 0,
    old_head: GENESIS_HASH,
    new_head: GENESIS_HASH,
    retired_dir: null,
    interlopers: 0,
    drifted: 0,
    old_key_retained: false,
    detail,
  }
}

function report(root: string, j: Journal, ok: boolean, interlopers: number, detail: string, newHead: string = j.new_head): RotationResult {
  return {
    ok,
    mode: j.mode,
    carried: ok ? j.new_count : 0,
    old_count: j.old_count,
    old_head: j.old_head,
    new_head: newHead,
    retired_dir: j.retired_dir,
    interlopers,
    drifted: 0,
    old_key_retained: lstatOrNull(join(root, j.retired_dir, KEY_FILENAME)) !== null,
    detail,
  }
}

type RecordedSurface = { readonly rec: MemoryLedgerRecord; readonly content: string | null }

// Each recorded path's latest record, with the file's content when it still matches that record and null when it does not.
// A path that is not a regular file within the size bound is never read and counts as not matching.
function recordedSurfaces(root: string, records: readonly MemoryLedgerRecord[]): readonly RecordedSurface[] {
  const latest = new Map<string, MemoryLedgerRecord>()
  for (const r of records) latest.set(r.path, r)
  return [...latest.values()]
    .sort((a, b) => (a.path < b.path ? -1 : 1))
    .map((rec) => {
      // Followed, as attest and the verifier follow it: a recorded file may be reached through a link.
      const read = readBounded(join(root, rec.path), MAX_SURFACE_BYTES, true)
      const content = "data" in read ? read.data.toString("utf8") : null
      return { rec, content: content !== null && sha256Hex(content) === rec.content_hash ? content : null }
    })
}

function stagedPresent(root: string): boolean {
  return lstatOrNull(priv(root, STAGED_KEY)) !== null || lstatOrNull(priv(root, STAGED_LEDGER)) !== null
}

function stagedLedgerValid(root: string, j: Journal, key: string): boolean {
  if (j.new_count === 0) return true
  if (lstatOrNull(priv(root, STAGED_LEDGER))?.isFile() !== true) return false
  try {
    const records = readMemoryLedger(priv(root, STAGED_LEDGER))
    return verifyMemoryChain(records, key) === j.new_count && records.at(-1)?.hash === j.new_head
  } catch {
    return false
  }
}

// The installed ledger must start with exactly our records and verify in full under the new key;
// anything a concurrent writer appended is kept only if it verifies too.
function ledgerHolds(ledgerPath: string, own: readonly MemoryLedgerRecord[], key: string): boolean {
  try {
    const back = readMemoryLedger(ledgerPath)
    if (back.length < own.length || !own.every((r, i) => back[i]?.hash === r.hash)) return false
    verifyMemoryChain(back, key)
    return true
  } catch {
    return false
  }
}

// Puts our records back until the installed ledger holds. Returns how often it had to, or null when it would not hold.
function postVerify(ledgerPath: string, own: readonly MemoryLedgerRecord[], key: string, retiredAbs: string): number | null {
  let repaired = 0
  while (!ledgerHolds(ledgerPath, own, key)) {
    if (repaired === MAX_TRIES) return null
    if (lstatOrNull(ledgerPath) !== null) {
      const evidence = interloperPath(retiredAbs)
      copyFileSync(ledgerPath, evidence)
      chmodSync(evidence, 0o600)
    }
    const tmp = `${ledgerPath}.tmp`
    rmSync(tmp, { force: true })
    writeNew(tmp, own.map((r) => `${JSON.stringify(r)}\n`).join(""))
    renameSync(tmp, ledgerPath)
    fsyncDir(dirname(ledgerPath))
    repaired++
  }
  return repaired
}

// Steps 5 to 8. `from` is the last stage durably reached.
function finish(root: string, start: Journal, from: "ledger-retired" | "key-installed", onStage: RotationOptions["onStage"]): RotationResult {
  let j = start
  const keyPath = memoryKeyPath(root)
  const ledgerPath = memoryLedgerPath(root)
  const retiredAbs = join(root, j.retired_dir)
  let interlopers = 0

  if (from === "ledger-retired") {
    if (j.mode === "scheduled") {
      const retiredKey = join(retiredAbs, KEY_FILENAME)
      rmSync(retiredKey, { force: true })
      writeNew(retiredKey, readFileSync(keyPath))
      fsyncDir(retiredAbs)
    }
    // A ledger that reappeared while none should exist was written under the old key; installing
    // the new key beside it would hand the verifier a ledger and key that disagree. The check that
    // finds no ledger is the last step before the rename, so nothing slow sits between them.
    for (let i = 0; lstatOrNull(ledgerPath) !== null; i++) {
      if (i === MAX_TRIES) return report(root, j, false, interlopers, "another writer kept creating a ledger; journal left in place, resume to retry")
      retire(ledgerPath, interloperPath(retiredAbs))
      interlopers++
    }
    renameSync(priv(root, STAGED_KEY), keyPath)
    fsyncDir(dirname(keyPath))
    j = advance(root, j, "key-installed")
    onStage?.("key-installed")
  }

  if (j.new_count === 0) return complete(root, j, null, interlopers)
  const stagedLedger = priv(root, STAGED_LEDGER)
  const own = readMemoryLedger(stagedLedger)
  // A crash between the link and the removal of the staged name leaves both names on one file: the link is already made.
  const staged = lstatOrNull(stagedLedger)
  const there = lstatOrNull(ledgerPath)
  let linked = staged !== null && there !== null && staged.dev === there.dev && staged.ino === there.ino
  for (let i = 0; i < MAX_TRIES && !linked; i++) {
    try {
      linkSync(stagedLedger, ledgerPath)
      linked = true
    } catch (e) {
      if (errCode(e) !== "EEXIST") throw e
      retire(ledgerPath, interloperPath(retiredAbs))
      interlopers++
    }
  }
  if (!linked) return report(root, j, false, interlopers, "another writer kept creating a ledger; journal left in place, resume to retry")
  rmSync(stagedLedger)
  fsyncDir(dirname(ledgerPath))
  return complete(root, j, own, interlopers)
}

// Steps 7 and 8: check what was installed, then remove the journal. `own` is null when no ledger was written.
function complete(root: string, j: Journal, own: readonly MemoryLedgerRecord[] | null, before: number): RotationResult {
  const ledgerPath = memoryLedgerPath(root)
  const retiredAbs = join(root, j.retired_dir)
  const key = readMemoryKey(root) ?? ""
  let interlopers = before
  if (own !== null) {
    const repaired = postVerify(ledgerPath, own, key, retiredAbs)
    if (repaired === null) {
      return report(root, j, false, interlopers + MAX_TRIES, "the installed ledger did not verify after the swap; journal left in place")
    }
    interlopers += repaired
  } else {
    // No ledger was written, so one that is here came from another writer. It stays only if it verifies under the installed key.
    while (lstatOrNull(ledgerPath) !== null && !ledgerHolds(ledgerPath, [], key)) {
      if (interlopers - before === MAX_TRIES) {
        return report(root, j, false, interlopers, "another writer kept creating a ledger; journal left in place, resume to retry")
      }
      retire(ledgerPath, interloperPath(retiredAbs))
      interlopers++
    }
  }
  const installed = lstatOrNull(ledgerPath) === null ? [] : readMemoryLedger(ledgerPath)
  const drifted = recordedSurfaces(root, installed).filter((s) => s.content === null).length
  rmSync(rotationJournalPath(root))
  fsyncDir(join(root, PRIVATE_DIR))
  const changed =
    drifted === 0
      ? ""
      : `; ${drifted} recorded file(s) changed during the rotation and were not re-signed, so the verifier flags them until they are attested again`
  const detail =
    j.mode === "scheduled"
      ? `rotated: ${j.new_count} verified record(s) re-signed under the new key; old ledger and key retired to ${j.retired_dir}; ${interlopers} interloper(s) set aside${changed}`
      : `exposure rotation: new key installed; old ledger retired to ${j.retired_dir}; the old key was replaced and no copy was kept; ` +
        `${installed.length === 0 ? "no ledger is active" : "a ledger another writer started under the new key is active"}${changed}. ` +
        `Review memory content, then run "nomark-secure memory attest" to set a new baseline`
  return { ...report(root, j, true, interlopers, detail, installed.at(-1)?.hash ?? GENESIS_HASH), drifted }
}

/** One of the rotation's own small files, or null when it is not a regular file within the bound. No link is followed. */
function readSmall(path: string): string | null {
  const read = readBounded(path, MAX_SMALL_BYTES)
  return "data" in read ? read.data.toString("utf8") : null
}

function readKeyFile(path: string): string | null {
  const key = readSmall(path)?.trim() ?? ""
  return key.length > 0 ? key : null
}

// The records this rotation wrote, read back from the installed ledger, or null when they are not there.
function installedOwn(root: string, j: Journal, key: string): readonly MemoryLedgerRecord[] | null {
  try {
    const own = readMemoryLedger(memoryLedgerPath(root)).slice(0, j.new_count)
    return verifyMemoryChain(own, key) === j.new_count && own.at(-1)?.hash === j.new_head ? own : null
  } catch {
    return null
  }
}

function resume(root: string, opts: RotationOptions): RotationResult {
  const journalPath = rotationJournalPath(root)
  if (lstatOrNull(journalPath) === null) return refused(opts.mode, "nothing to resume: no rotation journal")
  const text = readSmall(journalPath)
  const j = text === null ? null : parseJournal(text)
  if (j === null) {
    // Until the staged key is renamed in and the staged ledger linked, a staged file exists; with
    // neither, the run had either changed nothing or finished the swap, so the journal holds nothing to act on.
    if (stagedPresent(root)) return refused(opts.mode, `cannot resume: the rotation journal is unreadable or malformed; ${WAY_FORWARD}`)
    try {
      rmSync(journalPath, { force: true })
    } catch {
      return refused(
        opts.mode,
        `cannot resume: what stands at the rotation journal is not a file and no staged files remain, so no swap was left half done; delete ${PRIVATE_DIR}/rotation.json by name, then run the rotation again`
      )
    }
    fsyncDir(dirname(journalPath))
    return refused(
      opts.mode,
      "the rotation journal was empty or malformed and no staged files remain, so no swap was left half done; journal removed; run the rotation again"
    )
  }
  if (j.mode !== opts.mode) return refused(opts.mode, "cannot resume: the journal was written for the other rotation mode")
  const retiredAbs = join(root, j.retired_dir)

  // A crash between a step and the journal write that records it leaves the stage one step behind the disk.
  let stage = j.stage === "staged" && lstatOrNull(join(retiredAbs, LEDGER_FILENAME)) !== null ? "ledger-retired" : j.stage

  // Nothing was swapped yet, whether or not the retired directory was made before the crash.
  if (stage === "staged") {
    rmSync(priv(root, STAGED_KEY), { force: true })
    rmSync(priv(root, STAGED_LEDGER), { force: true })
    removeDirIfEmpty(retiredAbs)
    removeDirIfEmpty(dirname(retiredAbs))
    rmSync(journalPath)
    return { ...report(root, j, false, 0, "interrupted before any change; staged files removed; run the rotation again"), retired_dir: null }
  }
  if (lstatOrNull(retiredAbs)?.isDirectory() !== true) return report(root, j, false, 0, CANNOT_RESUME)
  const installed = readKeyFile(memoryKeyPath(root))

  if (stage === "ledger-retired" && lstatOrNull(priv(root, STAGED_KEY)) === null) {
    // The staged key is gone. It is the installed key only if the staged ledger verifies under it.
    if (j.new_count > 0 && installed !== null && stagedLedgerValid(root, j, installed)) {
      stage = "key-installed"
    } else if (j.new_count === 0) {
      // Nothing shows which key is installed. The ledger is already retired, so a fresh rotation is safe.
      rmSync(journalPath)
      return report(root, j, false, 0, "interrupted after the ledger was retired; the staged key is gone; journal cleared; run the rotation again")
    } else {
      return report(root, j, false, 0, CANNOT_RESUME)
    }
  }

  if (stage === "key-installed" && j.new_count > 0 && lstatOrNull(priv(root, STAGED_LEDGER)) === null) {
    // The staged ledger is gone: it was installed and only the checks and the journal removal were left.
    const own = installed === null ? null : installedOwn(root, j, installed)
    return own === null ? report(root, j, false, 0, CANNOT_RESUME) : complete(root, j, own, 0)
  }

  const key = stage === "ledger-retired" ? readKeyFile(priv(root, STAGED_KEY)) : installed
  if (key === null || !stagedLedgerValid(root, j, key)) return report(root, j, false, 0, CANNOT_RESUME)
  return finish(root, j, stage, opts.onStage)
}

export function rotateMemoryKey(root: string, opts: RotationOptions): RotationResult {
  const { mode } = opts
  const env = opts.env ?? process.env
  const set = (v: string | undefined): boolean => v !== undefined && v.length > 0
  if (set(env["NOMARK_MEMORY_KEY"]) || set(env["NOMARK_MEMORY_LEDGER"])) {
    return refused(mode, "refused: NOMARK_MEMORY_KEY or NOMARK_MEMORY_LEDGER is set, so the verifier reads a different key or ledger than rotation would change")
  }
  const privateDir = join(root, PRIVATE_DIR)
  const keyPath = memoryKeyPath(root)
  const ledgerPath = memoryLedgerPath(root)
  // A FIFO or device at the key or ledger would block the read that follows; a link would be read through.
  const dirs = [privateDir, join(privateDir, "retired")].map(lstatOrNull)
  const files = [keyPath, ledgerPath].map(lstatOrNull)
  if (dirs.some((st) => st !== null && !st.isDirectory()) || files.some((st) => st !== null && !st.isFile())) {
    return refused(mode, "refused: the private directory, key, ledger or retired directory is a symbolic link, or is not a regular file or directory")
  }
  // lstat follows every component but the last, so a link above the private directory would move the whole swap outside the estate.
  try {
    resolveInside(root, `${PRIVATE_DIR}/retired`, { mustExist: false })
  } catch (err) {
    if (!(err instanceof ScopeError)) throw err
    return refused(mode, `refused: the path from the estate root to the retired directory cannot be used (${err.message})`)
  }
  if (opts.resume === true) return resume(root, opts)
  if (lstatOrNull(rotationJournalPath(root)) !== null) {
    return refused(mode, `refused: a rotation was interrupted (${PRIVATE_DIR}/rotation.json exists); resuming is an owner action`)
  }
  const oldKey = readMemoryKey(root)
  if (oldKey === null || oldKey.length === 0) return refused(mode, "refused: there is no memory-integrity key to rotate")

  const newKey = randomBytes(32).toString("hex")
  const ts = opts.now.toISOString()
  const fresh: MemoryLedgerRecord[] = []
  let oldHashes: readonly string[]

  if (mode === "scheduled") {
    let old: MemoryLedgerRecord[]
    try {
      old = readMemoryLedger(ledgerPath)
      verifyMemoryChain(old, oldKey)
    } catch {
      return refused(mode, "refused: the memory-integrity ledger does not verify under the current key")
    }
    oldHashes = old.map((r) => r.hash)
    // The trust ledger is held to the same rule as every other surface: no matching record, no signature.
    const surfaces = recordedSurfaces(root, old)
    const drifted = surfaces.filter((s) => s.content === null)
    if (drifted.length > 0) {
      return refused(
        mode,
        `refused: ${drifted.length} recorded surface file(s) missing or changed since their record, first ${drifted[0]?.rec.path ?? ""}`
      )
    }
    for (const { rec, content } of surfaces) {
      if (content !== null) fresh.push(buildMemoryRecord(fresh, { surface: rec.surface, path: rec.path, content, ts }, newKey))
    }
  } else {
    oldHashes = readLedger(ledgerPath).records.map((r) => r.hash)
  }

  const retiredRel = `${PRIVATE_DIR}/retired/${ts.slice(0, 19).replace(/[-:]/g, "")}Z`
  const retiredAbs = join(root, retiredRel)
  let j: Journal = {
    version: 1,
    mode,
    started: ts,
    stage: "staged",
    old_count: oldHashes.length,
    old_head: oldHashes.at(-1) ?? GENESIS_HASH,
    new_count: fresh.length,
    new_head: fresh.at(-1)?.hash ?? GENESIS_HASH,
    retired_dir: retiredRel,
  }

  // With no journal, staged files are left from an abandoned run: the staged key was never
  // installed, and a staged ledger is either not installed or a second name of the installed one.
  try {
    rmSync(priv(root, STAGED_KEY), { force: true })
    rmSync(priv(root, STAGED_LEDGER), { force: true })
  } catch {
    return refused(
      mode,
      `refused: staged files from an abandoned rotation could not be removed; delete ${PRIVATE_DIR}/${STAGED_KEY} and ${PRIVATE_DIR}/${STAGED_LEDGER}, then run the rotation again`
    )
  }

  const created: string[] = []
  let madeParent = false
  let madeRetired = false
  try {
    writeNew(rotationJournalPath(root), `${JSON.stringify(j)}\n`)
    created.push(rotationJournalPath(root))
    writeNew(priv(root, STAGED_KEY), `${newKey}\n`)
    created.push(priv(root, STAGED_KEY))
    if (fresh.length > 0) {
      writeNew(priv(root, STAGED_LEDGER), fresh.map((r) => `${JSON.stringify(r)}\n`).join(""))
      created.push(priv(root, STAGED_LEDGER))
    }
    madeParent = mkdirSync(dirname(retiredAbs), { recursive: true, mode: 0o700 }) !== undefined
    mkdirSync(retiredAbs, { mode: 0o700 })
    madeRetired = true
    fsyncDir(privateDir)
  } catch {
    for (const p of created) rmSync(p, { force: true })
    if (madeRetired) removeDirIfEmpty(retiredAbs)
    if (madeParent) removeDirIfEmpty(dirname(retiredAbs))
    return refused(mode, "refused: the rotation could not be staged; nothing was changed")
  }
  opts.onStage?.("staged")

  if (lstatOrNull(ledgerPath) !== null) retire(ledgerPath, join(retiredAbs, LEDGER_FILENAME))
  j = advance(root, j, "ledger-retired")
  opts.onStage?.("ledger-retired")

  return finish(root, j, "ledger-retired", opts.onStage)
}
