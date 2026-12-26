// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Access-log reading for the attack monitor (F-107 DEF-010).
//
// Intent: turn each line of the owner's own web access log, in Combined Log Format
// or one JSON object per line, into an AccessEvent the correlator can use.
// Failure Mode: a line that is not exactly one of the two formats is null; nothing
// is guessed and nothing throws. A line over MAX_LINE_BYTES is null before any other
// work, and forEachLine drops such a line unread and counts it as oversized. A JSON
// timestamp given as a bare number is epoch time whose unit is told by its size
// (seconds, milliseconds, microseconds or nanoseconds), so a log in seconds is not
// read as milliseconds and its windows stretched a thousandfold.
// Validation: pnpm exec vitest run src/defend/__tests__/monitor.test.ts.
// Trust Boundary: every byte of a log line is attacker-controlled. The source is the
// connection address field only; X-Forwarded-For and every other forwarded header
// are never read. Format (a) is scanned with indexOf and slices, and no pattern in
// this file has nested or overlapping quantifiers, so a hostile line cannot make
// matching slow. Anything printed that came from a log goes through
// sanitizeForDisplay.
// Invariants: forEachLine holds one 64 KiB chunk plus at most MAX_LINE_BYTES of a
// carried line, never the whole file.

import { closeSync, openSync, readSync } from "node:fs"

export type AccessEvent = {
  readonly ts_ms: number
  readonly source: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly ua: string
}

export const MAX_LINE_BYTES = 8192

const CHUNK_BYTES = 64 * 1024
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
const DIGITS = /^\d+$/
const STATUS = /^\d{3}$/
const ISO_HEAD = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d/
const ISO_FRACTION = /^\.\d{1,9}/
const ISO_ZONE = /^(?:Z|[+-]\d\d:\d\d)$/
const CSI = /\u001b\[[0-?]*[ -/]*[@-~]/g
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/g

export function parseAccessLine(line: string): AccessEvent | null {
  if (Buffer.byteLength(line, "utf8") > MAX_LINE_BYTES) return null
  const s = line.endsWith("\r") ? line.slice(0, -1) : line
  return s.startsWith("{") ? parseJsonLine(s) : parseCombinedLine(s)
}

// JSON.stringify escapes C0 controls only. DEL, the C1 block and the two Unicode line separators pass through raw.
const at = (code: number): string => String.fromCharCode(code)
const RAW_IN_JSON = new RegExp(`[${at(0x7f)}-${at(0x9f)}${at(0x2028)}${at(0x2029)}]`, "g")

/** One line of JSON that is safe to print: nothing in it can move a terminal's cursor, and it parses to the same value. */
export function jsonForTerminal(value: unknown): string {
  return JSON.stringify(value).replace(RAW_IN_JSON, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`)
}

export function sanitizeForDisplay(value: string, max: number = 120): string {
  const clean = value.replace(CSI, "").replace(CONTROL, "")
  return clean.length <= max ? clean : Array.from(clean).slice(0, max).join("")
}

export function forEachLine(
  path: string,
  onLine: (line: string) => void
): { readonly lines: number; readonly oversized: number } {
  const chunk = Buffer.alloc(CHUNK_BYTES)
  let carry: Buffer[] = []
  let carried = 0
  let dropping = false
  let lines = 0
  let oversized = 0
  const fd = openSync(path, "r")
  try {
    for (let n = readSync(fd, chunk, 0, CHUNK_BYTES, null); n > 0; n = readSync(fd, chunk, 0, CHUNK_BYTES, null)) {
      const view = chunk.subarray(0, n)
      let start = 0
      for (let nl = view.indexOf(10, start); ; nl = view.indexOf(10, start)) {
        const piece = view.subarray(start, nl === -1 ? n : nl)
        if (nl === -1) {
          if (!dropping && carried + piece.length > MAX_LINE_BYTES) {
            dropping = true
            carry = []
            carried = 0
          }
          if (!dropping) {
            carry.push(Buffer.from(piece))
            carried += piece.length
          }
          break
        }
        if (dropping || carried + piece.length > MAX_LINE_BYTES) {
          oversized++
        } else {
          onLine(Buffer.concat([...carry, piece]).toString("utf8"))
          lines++
        }
        dropping = false
        carry = []
        carried = 0
        start = nl + 1
      }
    }
  } finally {
    closeSync(fd)
  }
  if (dropping) {
    oversized++
  } else if (carried > 0) {
    onLine(Buffer.concat(carry).toString("utf8"))
    lines++
  }
  return { lines, oversized }
}

function parseCombinedLine(s: string): AccessEvent | null {
  const sp = s.indexOf(" ")
  const lb = s.indexOf("[", sp)
  if (sp <= 0 || lb === -1) return null
  const idents = s.slice(sp + 1, lb).split(" ")
  if (idents.length !== 3 || !idents[0] || !idents[1] || idents[2] !== "") return null
  const rb = lb + 27
  if (s[rb] !== "]" || !s.startsWith(" \"", rb + 1)) return null
  const ts_ms = parseClfTime(s.slice(lb + 1, rb))
  const reqEnd = s.indexOf("\" ", rb + 3)
  if (ts_ms === null || reqEnd === -1) return null
  const request = s.slice(rb + 3, reqEnd).split(" ")
  const [method, path, proto] = request
  if (request.length !== 3 || !method || !path || !proto) return null
  const statusEnd = s.indexOf(" ", reqEnd + 2)
  const bytesEnd = statusEnd === -1 ? -1 : s.indexOf(" ", statusEnd + 1)
  if (bytesEnd === -1 || s[bytesEnd + 1] !== "\"") return null
  const status = parseStatus(s.slice(reqEnd + 2, statusEnd))
  const bytes = s.slice(statusEnd + 1, bytesEnd)
  const refererEnd = s.indexOf("\" \"", bytesEnd + 2)
  const uaStart = refererEnd + 3
  if (status === null || (bytes !== "-" && !DIGITS.test(bytes))) return null
  if (refererEnd === -1 || !s.endsWith("\"") || s.length - 1 < uaStart) return null
  return { ts_ms, source: s.slice(0, sp), method, path, status, ua: s.slice(uaStart, s.length - 1) }
}

function parseJsonLine(s: string): AccessEvent | null {
  let parsed: unknown
  try {
    parsed = JSON.parse(s)
  } catch {
    return null
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return null
  const o = parsed as Readonly<Record<string, unknown>>
  const pick = (...keys: readonly string[]): unknown => {
    for (const k of keys) if (Object.hasOwn(o, k)) return o[k]
    return undefined
  }
  const ts = pick("ts", "time", "timestamp")
  const ts_ms = typeof ts === "number" ? epochMs(ts) : typeof ts === "string" ? parseIso(ts) : null
  const source = pick("ip", "remote_addr", "client_ip")
  const method = pick("method")
  const path = pick("path", "uri", "url")
  const status = parseStatus(pick("status"))
  const ua = pick("ua", "user_agent") ?? ""
  if (ts_ms === null || status === null || typeof ua !== "string") return null
  if (!isNonEmpty(source) || !isNonEmpty(method) || !isNonEmpty(path)) return null
  return { ts_ms, source, method, path, status, ua }
}

/** Below 1e11 a number is seconds (1e11 ms is 1973, 1e11 s is the year 5138); each further factor of 1000 is the next finer unit. */
function epochMs(n: number): number | null {
  if (!Number.isFinite(n) || n < 0) return null
  if (n < 1e11) return Math.round(n * 1000)
  if (n < 1e14) return Math.round(n)
  return Math.round(n < 1e17 ? n / 1000 : n / 1e6)
}

function isNonEmpty(v: unknown): v is string {
  return typeof v === "string" && v.length > 0
}

function parseStatus(v: unknown): number | null {
  const n = typeof v === "number" ? v : typeof v === "string" && STATUS.test(v) ? Number(v) : NaN
  return Number.isInteger(n) && n >= 100 && n <= 599 ? n : null
}

function isCalendarDay(year: number, month: number, day: number): boolean {
  return month >= 0 && month <= 11 && day >= 1 && day <= new Date(Date.UTC(year, month + 1, 0)).getUTCDate()
}

function parseClfTime(d: string): number | null {
  if (d.length !== 26 || d[2] !== "/" || d[6] !== "/" || d[11] !== ":" || d[14] !== ":" || d[17] !== ":") return null
  if (d[20] !== " " || (d[21] !== "+" && d[21] !== "-")) return null
  const num = (a: number, b: number): number => (DIGITS.test(d.slice(a, b)) ? Number(d.slice(a, b)) : NaN)
  const [day, year, hh, mm, ss, zh, zm] = [num(0, 2), num(7, 11), num(12, 14), num(15, 17), num(18, 20), num(22, 24), num(24, 26)]
  const month = MONTHS.indexOf(d.slice(3, 6))
  if (!(year >= 1970 && isCalendarDay(year, month, day))) return null
  if (!(hh <= 23 && mm <= 59 && ss <= 59 && zh <= 23 && zm <= 59)) return null
  const offset = (zh * 60 + zm) * 60_000
  return Date.UTC(year, month, day, hh, mm, ss) - (d[21] === "+" ? offset : -offset)
}

function parseIso(t: string): number | null {
  if (!ISO_HEAD.test(t)) return null
  let rest = t.slice(19)
  const fraction = ISO_FRACTION.exec(rest)
  if (fraction) rest = rest.slice(fraction[0].length)
  if (!ISO_ZONE.test(rest)) return null
  if (!isCalendarDay(Number(t.slice(0, 4)), Number(t.slice(5, 7)) - 1, Number(t.slice(8, 10)))) return null
  const ms = Date.parse(t)
  return Number.isFinite(ms) ? ms : null
}
