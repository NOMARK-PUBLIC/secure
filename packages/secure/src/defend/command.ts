// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// `nomark-secure defend ...`: the defender's command surface.
//
// Intent: route run, status, approve, deny, verify, monitor, triage and rotate to their
// modules, print what happened in plain lines or JSON, and return the package's exit codes:
// 0 nothing needs attention, 1 something does, 2 the command was not understood.
// Failure Mode: a held lock, a state file that fails validation and a decision ledger that
// does not verify each print one line saying what to do and return 1; nothing is guessed
// past them. An owner decision (approve, deny, rotate, verify --recover) from an agent
// caller or without a terminal is refused and writes nothing.
// Validation: pnpm exec vitest run src/defend/__tests__/command.test.ts.
// Trust Boundary: arguments are the operator's; the state file and the ledger are not, so
// every string printed from them goes through sanitizeForDisplay, and every --json line
// through jsonForTerminal, which escapes the controls JSON.stringify leaves raw. A waiting
// intent with a standing owner approval is shown as approved, not as asking again. The
// caller check reads environment variables an agent could unset: it raises the bar and is
// not a sandbox.
// Invariants: monitor and triage only report. Their signals are appended to the decision
// ledger when the working directory is an estate (it has a .nomark directory) and never
// trigger an action. A source is recorded as an HMAC under a key kept in the defender
// directory, never as its plain hash: there are few enough addresses to try them all. The
// tag is as private as that key file, which sits beside the ledger; it protects a ledger
// that is copied elsewhere on its own.

import { createHmac, randomBytes } from "node:crypto"
import { existsSync } from "node:fs"
import { join } from "node:path"
import { parseArgs } from "node:util"
import { callerFromEnv } from "../governance/approvals.js"
import { currentMemoryLedgerAnchor } from "./checks/ledger-integrity.js"
import { runDefender } from "./engine.js"
import { DefendFileError, ensureDefendDir, readOwn, writeOwn } from "./files.js"
import { hasStandingApproval, recordOwnerVerdict } from "./gate.js"
import type { OwnerVerdict } from "./gate.js"
import { DefendLockError, DefendStateError, loadState, saveState, setMemoryLedgerAnchor, withStateLock } from "./graph.js"
import { DefendLedgerError, appendLedger, readLedger, recoverLedger, verifyLedger } from "./ledger.js"
import { jsonForTerminal, sanitizeForDisplay } from "./monitor/access-log.js"
import { runMonitorCommand } from "./monitor/command.js"
import { runTriageCommand } from "./monitor/host-triage.js"
import { rotateMemoryKey } from "./remediate/rotate-key.js"
import { DEFEND_DIR, LIVE_INTENT_STATES, SEVERITY_ORDER, STATE_FILENAME } from "./types.js"
import type { DefendState, Intent, LedgerEvent, LedgerRecord, RunReport, Weakness } from "./types.js"

export type DefendIo = { readonly stdout: (line: string) => void; readonly stderr: (line: string) => void }

export type DefendDeps = {
  readonly root: string
  readonly env: Readonly<Record<string, string | undefined>>
  readonly isTTY: boolean
  readonly now: () => Date
  readonly platform?: string
}

const USAGE = [
  "usage: nomark-secure defend <command>",
  "  run [--apply] [--advisories <pnpm-audit.json>] [--json]",
  "                          list, assess, harden and retest; plan only without --apply",
  "  status [--json]         what the last run left open, and whether the decision ledger verifies",
  "  approve <intent-id>     owner only: let one waiting intent run on the next 'run --apply'",
  "  deny <intent-id>        owner only: refuse one waiting intent; a later run asks again while the weakness remains",
  "  verify [--recover]      verify the decision ledger; --recover sets a broken one aside (owner only)",
  "  monitor [--json] <access-log>...",
  "                          report attack-agent behaviour in your own access logs",
  "  triage [--json] [--root <dir>]...",
  "                          report signs of an attack agent running on this host",
  "  rotate memory-key [--exposure] [--resume]",
  "                          owner only: rotate the memory-integrity key",
]

function usage(io: DefendIo): number {
  for (const line of USAGE) io.stderr(line)
  return 2
}

function show(text: string | null): string {
  return sanitizeForDisplay(text ?? "", 240)
}

/** Runs fn; the refusals a run can meet become one actionable line and exit 1. */
function guarded(io: DefendIo, fn: () => number): number {
  try {
    return fn()
  } catch (err) {
    if (err instanceof DefendLockError) {
      io.stderr(`defend: ${show(err.message)}`)
    } else if (err instanceof DefendStateError) {
      io.stderr(`defend: the state file failed validation (${show(err.message)}); it is a cache: inspect it, then delete ${DEFEND_DIR}/${STATE_FILENAME}`)
    } else if (err instanceof DefendLedgerError) {
      io.stderr(`defend: the decision ledger does not verify (${show(err.message)}); run 'nomark-secure defend verify --recover'`)
    } else if (err instanceof DefendFileError) {
      io.stderr(`defend: ${show(err.message)}. If you did not put it there, treat the estate as tampered with`)
    } else {
      const code = err instanceof Error && "code" in err && typeof err.code === "string" ? ` (${show(err.code)})` : ""
      io.stderr(`defend: stopped on an unexpected error: ${err instanceof Error ? show(err.name) : "unknown"}${code}`)
    }
    return 1
  }
}

function ownerOnly(io: DefendIo, deps: DefendDeps, what: string): boolean {
  if (callerFromEnv(deps.env) === "agent") {
    io.stderr(`defend: refused: ${what} is an owner action and this caller is an agent`)
    return false
  }
  if (!deps.isTTY) {
    io.stderr(`defend: refused: ${what} needs an interactive terminal`)
    return false
  }
  return true
}

function bySeverity(a: Weakness, b: Weakness): number {
  return SEVERITY_ORDER.indexOf(b.severity) - SEVERITY_ORDER.indexOf(a.severity) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)
}

function nextStep(i: Intent, state: DefendState, ledger: readonly LedgerRecord[]): string {
  if (i.state !== "awaiting_approval") return "runs with --apply"
  if (hasStandingApproval(i, state, ledger)) return "approved; runs with --apply"
  return `approve with 'nomark-secure defend approve ${show(i.id)}'`
}

function printPosture(io: DefendIo, weaknesses: readonly Weakness[], pending: readonly Intent[], state: DefendState, ledger: readonly LedgerRecord[]): void {
  for (const w of [...weaknesses].filter((x) => x.state !== "verified").sort(bySeverity)) {
    io.stdout(`${w.state} ${w.severity} ${w.check}/${show(w.rule)}: ${show(w.summary)}`)
    if (w.escalation !== null) io.stdout(`  owner: ${show(w.escalation)}`)
  }
  for (const i of pending) io.stdout(`pending ${show(i.id)} ${i.action}: ${nextStep(i, state, ledger)}`)
}

function needsAttention(weaknesses: readonly Weakness[], pending: readonly Intent[]): boolean {
  return pending.length > 0 || weaknesses.some((w) => w.state !== "verified")
}

function printReport(io: DefendIo, report: RunReport, root: string): void {
  const verified = report.weaknesses.filter((w) => w.state === "verified").length
  io.stdout(
    `defend run: ${report.terminal} after ${report.rounds} round(s); ${report.assets} asset(s); ${report.changes} change(s)${report.applied ? "" : " (plan only: nothing in the estate was changed)"}; ${verified} weakness(es) verified closed`,
  )
  printPosture(io, report.weaknesses, report.pending, loadState(root), readLedger(root))
  printNotAssessed(io, report.skipped)
}

function printNotAssessed(io: DefendIo, skipped: RunReport["skipped"]): void {
  for (const s of skipped) io.stdout(`not assessed ${s.check}: ${show(s.reason)}`)
}

function cmdRun(args: readonly string[], io: DefendIo, deps: DefendDeps): number {
  let values: { readonly apply?: boolean; readonly advisories?: string; readonly json?: boolean }
  try {
    values = parseArgs({
      args: [...args],
      options: { apply: { type: "boolean" }, advisories: { type: "string" }, json: { type: "boolean" } },
      strict: true,
      allowPositionals: false,
    }).values
  } catch {
    return usage(io)
  }
  return guarded(io, () => {
    const report = runDefender({
      root: deps.root,
      apply: values.apply === true,
      advisoriesPath: values.advisories ?? null,
      now: deps.now,
      env: deps.env,
      ...(deps.platform === undefined ? {} : { platform: deps.platform }),
    })
    if (values.json === true) io.stdout(jsonForTerminal(report))
    else printReport(io, report, deps.root)
    return report.terminal === "goals_met" && report.skipped.length === 0 ? 0 : 1
  })
}

function cmdStatus(args: readonly string[], io: DefendIo, deps: DefendDeps): number {
  let json: boolean
  try {
    json = parseArgs({ args: [...args], options: { json: { type: "boolean" } }, strict: true, allowPositionals: false }).values.json === true
  } catch {
    return usage(io)
  }
  return guarded(io, () => {
    const state = loadState(deps.root)
    const pending = state.intents.filter((i) => LIVE_INTENT_STATES.includes(i.state))
    const ledger = readLedger(deps.root)
    const records = verifyLedger(ledger)
    if (json) {
      io.stdout(
        jsonForTerminal({
          inventory_ts: state.inventory_ts,
          assets: state.assets.length,
          weaknesses: state.weaknesses,
          pending,
          not_assessed: state.not_assessed,
          ledger_records: records,
        }),
      )
    } else {
      io.stdout(
        `defend status: last listed ${show(state.inventory_ts ?? "never")}; ${state.assets.length} asset(s); decision ledger verifies (${records} record(s))`,
      )
      printPosture(io, state.weaknesses, pending, state, ledger)
      printNotAssessed(io, state.not_assessed)
    }
    // What the last run could not look at is not clean, whatever the weaknesses say.
    return state.inventory_ts === null || state.not_assessed.length > 0 || needsAttention(state.weaknesses, pending) ? 1 : 0
  })
}

function cmdVerdict(verdict: OwnerVerdict, args: readonly string[], io: DefendIo, deps: DefendDeps): number {
  const [intentId, ...extra] = args
  if (intentId === undefined || extra.length > 0 || intentId.startsWith("-")) return usage(io)
  return guarded(io, () => {
    const result = recordOwnerVerdict(deps.root, intentId, verdict, { env: deps.env, isTTY: deps.isTTY, now: deps.now() })
    if (!result.ok) {
      io.stderr(`defend ${verdict}: ${result.reason}`)
      return 1
    }
    io.stdout(
      verdict === "approve"
        ? `defend approve: recorded; it runs on the next 'nomark-secure defend run --apply' and is used once`
        : `defend deny: recorded; this intent is refused. A later run asks again while the weakness remains`,
    )
    return 0
  })
}

function cmdVerify(args: readonly string[], io: DefendIo, deps: DefendDeps): number {
  let recover: boolean
  try {
    recover = parseArgs({ args: [...args], options: { recover: { type: "boolean" } }, strict: true, allowPositionals: false }).values.recover === true
  } catch {
    return usage(io)
  }
  if (!recover) {
    return guarded(io, () => {
      io.stdout(`defend verify: the decision ledger verifies (${verifyLedger(readLedger(deps.root))} record(s))`)
      return 0
    })
  }
  if (!ownerOnly(io, deps, "recovering the decision ledger")) return 1
  return guarded(io, () =>
    withStateLock(deps.root, () => {
      const result = recoverLedger(deps.root, deps.now())
      io.stdout(
        `defend verify: broken ledger set aside as ${show(result.setAside)}; ${result.kept} record(s) before the break were valid; a new ledger starts from a recovery record. Approvals in the old ledger no longer count.`,
      )
      return 0
    }),
  )
}

function cmdRotate(args: readonly string[], io: DefendIo, deps: DefendDeps): number {
  let exposure: boolean
  let resume: boolean
  let what: readonly string[]
  try {
    const parsed = parseArgs({
      args: [...args],
      options: { exposure: { type: "boolean" }, resume: { type: "boolean" } },
      strict: true,
      allowPositionals: true,
    })
    exposure = parsed.values.exposure === true
    resume = parsed.values.resume === true
    what = parsed.positionals
  } catch {
    return usage(io)
  }
  if (what.length !== 1 || what[0] !== "memory-key") return usage(io)
  if (!ownerOnly(io, deps, "rotating a key")) return 1
  return guarded(io, () =>
    withStateLock(deps.root, () => {
      const now = deps.now()
      const state = loadState(deps.root)
      verifyLedger(readLedger(deps.root))
      const mode = exposure ? "exposure" : "scheduled"
      const result = rotateMemoryKey(deps.root, { mode, now, resume, env: deps.env })
      appendLedger(deps.root, {
        type: "rotation",
        subject: "memory-key",
        data: {
          mode: result.mode,
          ok: result.ok,
          resume,
          carried: result.carried,
          interlopers: result.interlopers,
          drifted: result.drifted,
          old_head: result.old_head,
          new_head: result.new_head,
        },
        ts: now.toISOString(),
      })
      if (result.ok) saveState(deps.root, setMemoryLedgerAnchor(state, currentMemoryLedgerAnchor(deps.root, now)))
      // The detail is the worker's own text and can run past the usual line limit when it also reports drift.
      const line = `defend rotate: ${result.ok ? "rotated" : "not rotated"} (${result.mode}); ${sanitizeForDisplay(result.detail, 600)}`
      if (result.ok) io.stdout(line)
      else io.stderr(line)
      if (result.retired_dir !== null) io.stdout(`defend rotate: retired files are in ${show(result.retired_dir)}`)
      return result.ok ? 0 : 1
    }),
  )
}

const SALT_FILENAME = "source-salt"

/** The estate's key for tagging sources, made on first use. */
function sourceSalt(root: string): string {
  const dir = ensureDefendDir(root)
  const kept = readOwn(join(dir, SALT_FILENAME), 256, "the source salt")?.trim()
  if (kept !== undefined && /^[0-9a-f]{64}$/.test(kept)) return kept
  const salt = randomBytes(32).toString("hex")
  writeOwn(dir, SALT_FILENAME, `${salt}\n`)
  return salt
}

/** Swaps a signal's plain source hash for the keyed tag before it is written. */
function tagged(event: LedgerEvent, salt: () => string): LedgerEvent {
  const { source_hash: hash, ...rest } = event.data
  if (typeof hash !== "string") return event
  return { ...event, data: { ...rest, source_tag: createHmac("sha256", salt()).update(hash).digest("hex") } }
}

/** Signals are kept until the command is done, then written under the lock in one go. */
function withSignals(io: DefendIo, deps: DefendDeps, run: (record: (event: LedgerEvent) => void) => number): number {
  const events: LedgerEvent[] = []
  const code = run((event) => events.push(event))
  if (events.length === 0 || !existsSync(join(deps.root, ".nomark"))) return code
  try {
    withStateLock(deps.root, () => {
      let salt: string | null = null
      const lazySalt = (): string => (salt ??= sourceSalt(deps.root))
      for (const event of events) appendLedger(deps.root, { ...tagged(event, lazySalt), ts: deps.now().toISOString() })
    })
    return code
  } catch (err) {
    io.stderr(`defend: the signals above were not recorded in the decision ledger (${err instanceof Error ? show(err.name) : "unknown"})`)
    return code === 0 ? 1 : code
  }
}

export function runDefendCommand(args: readonly string[], io: DefendIo, deps: DefendDeps): number {
  const [sub, ...rest] = args
  switch (sub) {
    case "run":
      return cmdRun(rest, io, deps)
    case "status":
      return cmdStatus(rest, io, deps)
    case "approve":
      return cmdVerdict("approve", rest, io, deps)
    case "deny":
      return cmdVerdict("deny", rest, io, deps)
    case "verify":
      return cmdVerify(rest, io, deps)
    case "rotate":
      return cmdRotate(rest, io, deps)
    case "monitor":
      return withSignals(io, deps, (record) => runMonitorCommand(rest, io, record))
    case "triage":
      return withSignals(io, deps, (record) => runTriageCommand(rest, io, record, { cwd: deps.root }))
    default:
      return usage(io)
  }
}
