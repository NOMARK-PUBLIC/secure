// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Host triage for the attack monitor (F-107 DEF-011).
//
// Intent: say whether an instance of the attack tool appears to be running on a host
// we own, from its listening ports, the proxy and CA variables it injects into its
// workers, and the files it leaves, without opening a socket or fetching anything.
// Failure Mode: anything that could not be looked at is reported in coverage and
// turns a clean result into "partial" or "skipped"; only a full look with no hit is
// "no-indicators", and even that names itself as no proof of absence. Malformed
// /proc rows are skipped. A procRoot that cannot be listed at all throws rather
// than pass for an empty process table.
// Validation: pnpm exec vitest run src/defend/__tests__/host-triage.test.ts.
// Trust Boundary: /proc/<pid>/environ holds other processes' secrets. envFlags reduces
// each buffer to two booleans; no variable value is returned, stored, logged or
// thrown, and the snapshot carries only pids and flags. The --json line goes through
// jsonForTerminal, so no control character in a path reaches the terminal raw.
// Invariants: no network call of any kind; the collector only reads files.

import { lstatSync, readdirSync, readFileSync } from "node:fs"
import { join } from "node:path"
import { parseArgs } from "node:util"

import type { LedgerEvent, Severity } from "../types.js"
import { jsonForTerminal } from "./access-log.js"
import { loadIndicators } from "./indicators.js"
import type { HostIndicators } from "./indicators.js"

export type Listener = { readonly address: string; readonly port: number }

export type ProcessFlags = { readonly pid: number; readonly proxy_env: boolean; readonly mitm_ca_env: boolean }

export type HostSnapshot = {
  readonly platform: string
  /** null: the listener table could not be read. */
  readonly listeners: readonly Listener[] | null
  readonly processes: readonly ProcessFlags[]
  readonly processes_unreadable: number
  readonly artefacts: readonly string[]
  readonly searched: readonly string[]
  /** Search roots that are missing or held a place that could not be examined. */
  readonly roots_unread: number
}

export type TriageVerdict = "suspected" | "no-indicators" | "partial" | "skipped"

export type TriageHit = { readonly indicator: string; readonly severity: Severity; readonly detail: string }

export type TriageReport = {
  readonly verdict: TriageVerdict
  readonly hits: readonly TriageHit[]
  readonly coverage: readonly string[]
}

export type TriageIo = { readonly stdout: (line: string) => void; readonly stderr: (line: string) => void }

const LISTEN = "0A"
const HEX4 = /^[0-9A-Fa-f]{4}$/
const HEX8 = /^[0-9A-Fa-f]{8}$/
const HEX32 = /^[0-9A-Fa-f]{32}$/
const PID = /^\d+$/
const STATIC_LINE = "whoever runs the tool can alter each of these fixed indicators, so finding none proves nothing"
const LEAD_LINE = "one medium indicator: a lead, not a finding"
const VISIBLE_LINE = "only processes visible to this user were examined"
const USAGE = "usage: defend triage [--json] [--root <dir>]..."

export function parseProcNetTcp(text: string): Listener[] {
  const out: Listener[] = []
  for (const line of text.split("\n").slice(1)) {
    const fields = line.trim().split(/\s+/)
    if (fields[3] !== LISTEN) continue
    const [addr, port, extra] = (fields[1] ?? "").split(":")
    if (addr === undefined || port === undefined || extra !== undefined || !HEX4.test(port)) continue
    if (HEX8.test(addr)) {
      const bytes = (addr.match(/../g) ?? []).map((b) => parseInt(b, 16)).reverse()
      out.push({ address: bytes.join("."), port: parseInt(port, 16) })
    } else if (HEX32.test(addr)) {
      const hex = addr.toLowerCase()
      out.push({ address: /^0+$/.test(hex) ? "::" : hex, port: parseInt(port, 16) })
    }
  }
  return out
}

export function envFlags(
  environ: Buffer,
  host: HostIndicators
): { readonly proxy_env: boolean; readonly mitm_ca_env: boolean } {
  let proxy_env = false
  let mitm_ca_env = false
  for (const entry of environ.toString("utf8").split("\0")) {
    const eq = entry.indexOf("=")
    if (eq <= 0) continue
    const name = entry.slice(0, eq)
    if (host.proxy_env_names.includes(name)) proxy_env = true
    if (host.ca_env_names.includes(name) && entry.endsWith(host.ca_filename)) mitm_ca_env = true
  }
  return { proxy_env, mitm_ca_env }
}

function readListeners(procRoot: string): Listener[] | null {
  let found: Listener[] | null = null
  for (const name of ["tcp", "tcp6"]) {
    try {
      const rows = parseProcNetTcp(readFileSync(join(procRoot, "net", name), "utf8"))
      found = [...(found ?? []), ...rows]
    } catch {
      continue
    }
  }
  return found
}

/** "absent" only when the place is known not to exist; anything that could not be examined is "unread". */
function probe(path: string, list: boolean): "present" | "absent" | "unread" {
  try {
    if (list) readdirSync(path)
    else lstatSync(path)
    return "present"
  } catch (e) {
    const code = e instanceof Error && "code" in e ? e.code : undefined
    return !list && (code === "ENOENT" || code === "ENOTDIR") ? "absent" : "unread"
  }
}

export function collectHostSnapshot(
  opts: { readonly searchRoots: readonly string[]; readonly procRoot?: string; readonly platform?: string },
  host: HostIndicators = loadIndicators().host
): HostSnapshot {
  const platform = opts.platform ?? process.platform
  const procRoot = opts.procRoot ?? "/proc"
  const artefacts: string[] = []
  let roots_unread = 0
  for (const root of opts.searchRoots) {
    // A root that is not there (a mistyped --root) or cannot be listed was not searched.
    let unread = probe(root, true) !== "present"
    for (const path of host.data_paths) {
      for (const candidate of [join(root, path), join(root, "data", path)]) {
        const seen = probe(candidate, false)
        if (seen === "present") artefacts.push(candidate)
        if (seen === "unread") unread = true
      }
    }
    if (unread) roots_unread += 1
  }
  const base = { platform, artefacts, searched: [...opts.searchRoots], roots_unread }
  if (platform !== "linux") return { ...base, listeners: null, processes: [], processes_unreadable: 0 }

  const processes: ProcessFlags[] = []
  let processes_unreadable = 0
  for (const name of readdirSync(procRoot)) {
    if (!PID.test(name)) continue
    let environ: Buffer
    try {
      environ = readFileSync(join(procRoot, name, "environ"))
    } catch {
      processes_unreadable += 1
      continue
    }
    const flags = envFlags(environ, host)
    if (flags.proxy_env || flags.mitm_ca_env) processes.push({ pid: Number(name), ...flags })
  }
  return { ...base, listeners: readListeners(procRoot), processes, processes_unreadable }
}

export function triageHost(snapshot: HostSnapshot, host: HostIndicators = loadIndicators().host): TriageReport {
  const hits: TriageHit[] = []
  // One server bound on IPv4 and IPv6 is one server: a port is counted once.
  const ports = new Set<number>()
  for (const l of snapshot.listeners ?? []) {
    if (ports.has(l.port)) continue
    ports.add(l.port)
    if (l.port === host.proxy_port) {
      hits.push({ indicator: "recording-proxy-port", severity: "high", detail: `listener on ${l.address}:${l.port}` })
    } else if (l.port === host.server_port) {
      hits.push({ indicator: "server-port", severity: "medium", detail: `listener on ${l.address}:${l.port}` })
    }
  }
  for (const p of snapshot.processes) {
    if (p.mitm_ca_env && p.proxy_env) {
      hits.push({ indicator: "process-proxy-and-ca", severity: "high", detail: `pid ${p.pid}` })
    } else if (p.mitm_ca_env) {
      hits.push({ indicator: "process-ca", severity: "medium", detail: `pid ${p.pid}` })
    }
  }
  for (const a of snapshot.artefacts) {
    const indicator = a.endsWith(host.ca_filename) ? "ca-artefact" : "data-artefact"
    hits.push({ indicator, severity: "medium", detail: a })
  }

  const linux = snapshot.platform === "linux"
  const coverage: string[] = [`searched ${snapshot.searched.length} root(s) for artefacts`]
  if (snapshot.roots_unread > 0) {
    coverage.push(`${snapshot.roots_unread} of ${snapshot.searched.length} search root(s) are missing or could not be read`)
  }
  if (!linux) {
    coverage.push(`listeners and process environments not examined on platform ${snapshot.platform}`)
  } else {
    coverage.push(
      snapshot.listeners === null
        ? "listener table could not be read"
        : `listener table read: ${snapshot.listeners.length} listening socket(s)`
    )
    coverage.push(`process environments read; ${snapshot.processes.length} process(es) carry a flagged variable`)
    coverage.push(VISIBLE_LINE)
    if (snapshot.processes_unreadable > 0) {
      coverage.push(`${snapshot.processes_unreadable} process environment(s) could not be read`)
    }
  }

  const high = hits.filter((h) => h.severity === "high").length
  let verdict: TriageVerdict
  if (high > 0 || hits.length - high >= 2) {
    verdict = "suspected"
  } else if (hits.length > 0) {
    verdict = "partial"
    coverage.push(LEAD_LINE)
  } else if (!linux) {
    verdict = "skipped"
  } else if (snapshot.listeners === null || snapshot.processes_unreadable > 0 || snapshot.roots_unread > 0) {
    verdict = "partial"
  } else {
    verdict = "no-indicators"
  }
  coverage.push(STATIC_LINE)
  return { verdict, hits, coverage }
}

export function runTriageCommand(
  args: readonly string[],
  io: TriageIo,
  record?: (event: LedgerEvent) => void,
  deps?: { readonly collect?: (roots: readonly string[]) => HostSnapshot; readonly cwd?: string }
): number {
  let json: boolean
  let roots: readonly string[]
  try {
    const { values } = parseArgs({
      args: [...args],
      options: { json: { type: "boolean" }, root: { type: "string", multiple: true } },
      strict: true,
      allowPositionals: false
    })
    json = values.json === true
    roots = values.root ?? [deps?.cwd ?? process.cwd()]
  } catch (err) {
    io.stderr(`defend triage: ${err instanceof Error ? err.message : String(err)}`)
    io.stderr(USAGE)
    return 2
  }

  const collect = deps?.collect ?? ((r: readonly string[]): HostSnapshot => collectHostSnapshot({ searchRoots: r }))
  let snapshot: HostSnapshot
  try {
    snapshot = collect(roots)
  } catch {
    record?.({ type: "signal", subject: "host-triage", data: { verdict: "skipped", hits: 0, high: 0 } })
    io.stderr("defend triage: the host could not be examined; nothing was looked at")
    return 1
  }
  const report = triageHost(snapshot)
  const high = report.hits.filter((h) => h.severity === "high").length
  record?.({ type: "signal", subject: "host-triage", data: { verdict: report.verdict, hits: report.hits.length, high } })

  if (json) {
    io.stdout(jsonForTerminal(report))
  } else {
    io.stdout(`verdict: ${report.verdict}`)
    for (const h of report.hits) io.stdout(`hit: ${h.indicator} (${h.severity}) ${h.detail}`)
    for (const line of report.coverage) io.stdout(`coverage: ${line}`)
  }
  return report.verdict === "no-indicators" ? 0 : 1
}
