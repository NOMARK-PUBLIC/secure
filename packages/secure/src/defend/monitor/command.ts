// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// `defend monitor`: read the owner's own access logs and report attack-agent signals
// (F-107 DEF-010).
//
// Intent: one pass over the named log files through one Correlator, printing each
// signal with its guidance and a summary that says how much of the input was used.
// Failure Mode: a bad flag, no file, or a path that is not a readable file is exit 2
// with a usage or error line on stderr. Exit 0 means the whole input was looked at and
// nothing found. Exit 1 means at least one signal, or a partial look: no event parsed
// from a non-empty input, a line dropped as oversized, a source evicted, or a step
// back in time further than the correlator reorders; the summary (and the partial
// list in --json) says which. Skipped lines are counted in the summary, never
// silently lost.
// Validation: pnpm exec vitest run src/defend/__tests__/monitor.test.ts.
// Trust Boundary: log content is attacker-controlled. Every log-derived string that
// is printed goes through sanitizeForDisplay, and the --json line through
// jsonForTerminal, so no control character reaches the terminal. The event handed to
// the recorder carries the source's sha256, never the raw source, a path or a
// User-Agent. That hash can be reversed by trying every address, so the recorder must
// key it before it is stored; the defend command does.

import { statSync } from "node:fs"
import { parseArgs } from "node:util"

import { SEVERITY_ORDER } from "../types.js"
import type { LedgerEvent } from "../types.js"
import { forEachLine, jsonForTerminal, MAX_LINE_BYTES, parseAccessLine, sanitizeForDisplay } from "./access-log.js"
import { Correlator } from "./correlate.js"

export type MonitorIo = { readonly stdout: (line: string) => void; readonly stderr: (line: string) => void }

const USAGE = "usage: defend monitor [--json] <logfile> [<logfile>...]"
const MAX_RECORDED_SIGNALS = 50

function isFile(path: string): boolean {
  try {
    return statSync(path).isFile()
  } catch {
    return false
  }
}

export function runMonitorCommand(
  args: readonly string[],
  io: MonitorIo,
  record?: (event: LedgerEvent) => void
): number {
  let json: boolean
  let files: readonly string[]
  try {
    const parsed = parseArgs({
      args: [...args],
      options: { json: { type: "boolean", default: false } },
      strict: true,
      allowPositionals: true
    })
    json = parsed.values.json === true
    files = parsed.positionals
  } catch {
    io.stderr(USAGE)
    return 2
  }
  if (files.length === 0) {
    io.stderr(USAGE)
    return 2
  }
  const missing = files.find((f) => !isFile(f))
  if (missing !== undefined) {
    io.stderr(`defend monitor: not a file: ${sanitizeForDisplay(missing)}`)
    return 2
  }

  const correlator = new Correlator()
  let lines = 0
  let oversized = 0
  for (const file of files) {
    try {
      const counts = forEachLine(file, (line) => {
        const ev = parseAccessLine(line)
        if (ev) correlator.push(ev)
      })
      lines += counts.lines
      oversized += counts.oversized
    } catch (err) {
      const code = err instanceof Error && "code" in err && typeof err.code === "string" ? err.code : "read error"
      io.stderr(`defend monitor: cannot read ${sanitizeForDisplay(file)}: ${code}`)
      return 2
    }
  }
  const report = correlator.finish()
  const read = lines + oversized
  const skipped = read - report.events

  // The log decides how many signals there are; it must not decide how long the ledger grows.
  const bySeverity = [...report.signals].sort((a, b) => SEVERITY_ORDER.indexOf(b.severity) - SEVERITY_ORDER.indexOf(a.severity))
  for (const s of bySeverity.slice(0, MAX_RECORDED_SIGNALS)) {
    record?.({
      type: "signal",
      subject: s.rule,
      data: { severity: s.severity, source_hash: s.source_hash, indicator: s.indicator, count: s.count, window_s: s.window_s }
    })
  }
  const omitted = Math.max(0, report.signals.length - MAX_RECORDED_SIGNALS) + report.signals_dropped
  if (omitted > 0) record?.({ type: "signal", subject: "monitor-overflow", data: { omitted } })

  const noEvents = read > 0 && report.events === 0
  const partial: string[] = []
  if (noEvents) partial.push("no-events-parsed")
  if (oversized > 0) partial.push("oversized-lines-dropped")
  if (report.sources_evicted > 0) partial.push("sources-evicted")
  if (report.time_resets > 0) partial.push("time-order")

  if (json) {
    const signals = report.signals.map((s) => ({ ...s, source: sanitizeForDisplay(s.source) }))
    io.stdout(jsonForTerminal({ report: { ...report, signals }, lines: read, skipped, oversized, partial }))
  } else {
    for (const s of report.signals) {
      const indicator = s.indicator === null ? "" : ` indicator=${s.indicator}`
      io.stdout(`${s.rule} ${s.severity} source=${sanitizeForDisplay(s.source)} count=${s.count}${indicator}: ${s.guidance}`)
    }
    const dropped = oversized > 0 ? ` (partial: ${oversized} lines over ${MAX_LINE_BYTES} bytes were dropped unread)` : ""
    const empty = noEvents ? " (partial: no event was parsed: is the log in Combined Log Format or one JSON object per line?)" : ""
    const evicted = report.sources_evicted > 0 ? " (partial: evicted sources were correlated from scratch on return)" : ""
    const capped = report.signals_dropped > 0 ? ` (partial: ${report.signals_dropped} more were raised and not kept)` : ""
    const order =
      report.time_resets > 0
        ? ` (partial: the input went back in time ${report.time_resets} time(s) further than the monitor reorders, and each time that source was correlated from scratch: pass files oldest first, or sort the log by time)`
        : ""
    io.stdout(
      `defend monitor: ${read} lines read, ${report.events} events parsed, ${skipped} lines skipped${dropped}${empty}, ${report.sources_evicted} sources evicted${evicted}, ${report.signals.length} signals${capped}${order}`
    )
  }
  return report.signals.length > 0 || partial.length > 0 ? 1 : 0
}
