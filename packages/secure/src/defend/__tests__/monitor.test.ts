// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { setFlagsFromString } from "node:v8"
import { runInNewContext } from "node:vm"
import { afterEach, beforeEach, describe, expect, it } from "vitest"

import type { LedgerEvent } from "../types.js"
import type { AccessEvent } from "../monitor/access-log.js"
import { forEachLine, jsonForTerminal, MAX_LINE_BYTES, parseAccessLine, sanitizeForDisplay } from "../monitor/access-log.js"
import { runMonitorCommand } from "../monitor/command.js"
import { Correlator } from "../monitor/correlate.js"
import type { Signal } from "../monitor/correlate.js"
import { loadIndicators } from "../monitor/indicators.js"
import type { UaIndicator } from "../monitor/indicators.js"

let root = ""

beforeEach((): void => {
  root = mkdtempSync(join(tmpdir(), "nomark-defend-"))
})

afterEach((): void => {
  rmSync(root, { recursive: true, force: true })
})

const T0 = Date.UTC(2026, 11, 2, 10, 0, 0)
const BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
const ATTACKER = "198.51.100.23"
const RECON_UA = "python-requests/2.32 spa-api-recon"

const ev = (s: number, source: string, path: string, status = 200, ua = BROWSER): AccessEvent => ({
  ts_ms: T0 + s * 1000,
  source,
  method: "GET",
  path,
  status,
  ua
})

const uaFor = (ind: UaIndicator): string =>
  ind.match === "exact" ? ind.value : ind.match === "prefix" ? `${ind.value}1.4.2` : `Mozilla/5.0 (${ind.value})`

const run = (events: readonly AccessEvent[], maxSources?: number): readonly Signal[] => {
  const c = new Correlator(undefined, maxSources === undefined ? undefined : { maxSources })
  for (const e of events) c.push(e)
  return c.finish().signals
}

const clf = (ip: string, at: string, req: string, status: number, ua: string): string =>
  `${ip} - - [${at}] "${req}" ${status} 512 "-" "${ua}"`

const clfAt = (s: number): string => {
  const d = new Date(T0 + s * 1000)
  const pad = (n: number): string => String(n).padStart(2, "0")
  return `02/Dec/2026:${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} +0000`
}

describe("parseAccessLine", () => {
  it("parses Combined Log Format and JSON lines to the same event", () => {
    const expected: AccessEvent = {
      ts_ms: T0,
      source: "203.0.113.7",
      method: "GET",
      path: "/a?x=1",
      status: 200,
      ua: BROWSER
    }
    const a = parseAccessLine(clf("203.0.113.7", "02/Dec/2026:10:00:00 +0000", "GET /a?x=1 HTTP/1.1", 200, BROWSER))
    const b = parseAccessLine(
      JSON.stringify({ ts: "2026-12-02T10:00:00Z", ip: "203.0.113.7", method: "GET", path: "/a?x=1", status: 200, ua: BROWSER })
    )
    const c = parseAccessLine(
      JSON.stringify({ timestamp: T0, client_ip: "203.0.113.7", method: "GET", uri: "/a?x=1", status: "200", user_agent: BROWSER })
    )
    const d = parseAccessLine(clf("203.0.113.7", "02/Dec/2026:12:00:00 +0200", "GET /a?x=1 HTTP/1.1", 200, BROWSER))
    expect(a).toEqual(expected)
    expect(b).toEqual(expected)
    expect(c).toEqual(expected)
    expect(d).toEqual(expected)
  })

  it("returns null for malformed lines and never throws", () => {
    const bad = [
      "",
      "garbage",
      "{",
      "[1,2]",
      "null",
      `203.0.113.7 - - [02/Dec/2026:10:00:00 +0000] "GET /a HTTP/1.1 200 512 "-" "x"`,
      `203.0.113.7 - - [32/Dec/2026:10:00:00 +0000] "GET /a HTTP/1.1" 200 512 "-" "x"`,
      `203.0.113.7 - - [30/Feb/2026:10:00:00 +0000] "GET /a HTTP/1.1" 200 512 "-" "x"`,
      `203.0.113.7 - - [02/Dec/2026:10:00:00 +0000] "-" 400 0 "-" "-"`,
      `203.0.113.7 - - [02/Dec/2026:10:00:00 +0000] "GET /a HTTP/1.1" abc 512 "-" "x"`,
      `203.0.113.7 - - [02/Dec/2026:10:00:00 +0000] "GET /a HTTP/1.1" 200 512 "-" "x`,
      JSON.stringify({ ts: "2026-12-02T10:00:00", ip: "203.0.113.7", method: "GET", path: "/", status: 200 }),
      JSON.stringify({ ts: "2026-02-30T10:00:00Z", ip: "203.0.113.7", method: "GET", path: "/", status: 200 }),
      JSON.stringify({ ts: "yesterday", ip: "203.0.113.7", method: "GET", path: "/", status: 200 }),
      JSON.stringify({ ts: T0, ip: "203.0.113.7", method: "GET", path: "/", status: "abc" }),
      JSON.stringify({ ts: T0, ip: 7, method: "GET", path: "/", status: 200 }),
      JSON.stringify({ ts: T0, ip: "203.0.113.7", method: "GET", status: 200 })
    ]
    for (const line of bad) expect(parseAccessLine(line)).toBeNull()
  })

  it("returns null for a line longer than MAX_LINE_BYTES", () => {
    const ua = "a".repeat(MAX_LINE_BYTES)
    expect(parseAccessLine(clf("203.0.113.7", "02/Dec/2026:10:00:00 +0000", "GET / HTTP/1.1", 200, ua))).toBeNull()
  })

  it("takes the source from the connection address, never from x_forwarded_for", () => {
    const line = JSON.stringify({
      ts: T0,
      ip: "203.0.113.7",
      x_forwarded_for: "10.0.0.1",
      method: "GET",
      path: "/",
      status: 200,
      ua: BROWSER
    })
    expect(parseAccessLine(line)?.source).toBe("203.0.113.7")
    const forwardedOnly = JSON.stringify({ ts: T0, x_forwarded_for: "10.0.0.1", method: "GET", path: "/", status: 200 })
    expect(parseAccessLine(forwardedOnly)).toBeNull()
  })
})

describe("jsonForTerminal", () => {
  const LS = String.fromCharCode(0x2028)
  const PS = String.fromCharCode(0x2029)
  it("escapes every control code point JSON.stringify leaves raw, and still parses to the same value", () => {
    const value = { a: "x\u009b31m\u007f\u0085y", b: [`line${LS}sep${PS}`, "plain é ✓"], c: "esc\u001b[0m" }
    const text = jsonForTerminal(value)
    expect(text).not.toMatch(/[\u0000-\u001f\u007f-\u009f]/)
    expect(text.includes(LS) || text.includes(PS)).toBe(false)
    expect(JSON.parse(text)).toEqual(value)
    expect(text).toContain("plain é ✓")
  })
})

describe("sanitizeForDisplay", () => {
  it("strips ANSI sequences and control characters, then truncates", () => {
    expect(sanitizeForDisplay("\u001b[31mred\u001b[0m\rok\u009b\u007f")).toBe("redok")
    expect(sanitizeForDisplay("x".repeat(500))).toHaveLength(120)
    expect(sanitizeForDisplay("abcdef", 3)).toBe("abc")
  })
})

describe("Correlator", () => {
  it("fires ua-indicator for each inbound indicator and not for a browser", () => {
    const inbound = loadIndicators().user_agents.filter((i) => i.direction === "inbound")
    expect(inbound.length).toBeGreaterThan(0)
    for (const ind of inbound) {
      const signals = run([ev(0, ATTACKER, "/", 200, uaFor(ind)), ev(1, ATTACKER, "/x", 200, uaFor(ind))])
      expect(signals).toHaveLength(1)
      expect(signals[0]).toMatchObject({ rule: "ua-indicator", indicator: ind.id, severity: ind.severity, count: 2 })
    }
    expect(run([ev(0, ATTACKER, "/")])).toEqual([])
  })

  const denials = (): AccessEvent[] => [0, 1, 2, 3, 4].map((s) => ev(s, ATTACKER, "/admin", 403))
  const followUps = (start: number): AccessEvent[] =>
    Array.from({ length: 12 }, (_, i) => ev(start + i, ATTACKER, `/admin/v${i % 6}?try=${i % 6}`, 403))

  it("fires persistence-after-denial for denials followed by varied requests inside the window", () => {
    const signals = run([...denials(), ...followUps(10)])
    expect(signals).toHaveLength(1)
    expect(signals[0]).toMatchObject({
      rule: "persistence-after-denial",
      severity: "high",
      source: ATTACKER,
      count: 12,
      window_s: 600,
      first_ts_ms: T0,
      last_ts_ms: T0 + 21_000
    })
    expect(signals[0]?.guidance.length).toBeLessThan(240)
  })

  it("does not fire persistence-after-denial for a user who stops after denials", () => {
    expect(run(denials())).toEqual([])
  })

  it("does not fire persistence-after-denial for a heavy user with no denials", () => {
    const heavy = Array.from({ length: 300 }, (_, i) => ev(i, "203.0.113.9", `/page/${i % 50}`))
    expect(run(heavy)).toEqual([])
  })

  it("does not fire persistence-after-denial when the follow-ups fall outside the window", () => {
    expect(run([...denials(), ...followUps(700)])).toEqual([])
  })

  const scripts = (n: number, ua = BROWSER): AccessEvent[] =>
    Array.from({ length: n }, (_, i) => ev(i, ATTACKER, `/static/chunk-${i}.js?v=3`, 200, ua))

  it("fires bundle-sweep at 25 distinct scripts and not at 5", () => {
    const signals = run(scripts(25))
    expect(signals).toHaveLength(1)
    expect(signals[0]).toMatchObject({ rule: "bundle-sweep", severity: "medium", count: 25, window_s: 120 })
    expect(signals[0]?.guidance.length).toBeLessThan(240)
    expect(run(scripts(5))).toEqual([])
  })

  it("raises bundle-sweep to high when the source carries the recon User-Agent", () => {
    const signals = run(scripts(25, RECON_UA))
    const sweep = signals.find((s) => s.rule === "bundle-sweep")
    expect(sweep?.severity).toBe("high")
    expect(signals.find((s) => s.rule === "ua-indicator")?.indicator).toBe("artex-api-recon")
  })

  it("counts evicted sources when maxSources is exceeded", () => {
    const c = new Correlator(undefined, { maxSources: 2 })
    c.push(ev(0, "192.0.2.1", "/"))
    c.push(ev(1, "192.0.2.2", "/"))
    c.push(ev(2, "192.0.2.3", "/"))
    const report = c.finish()
    expect(report.sources_evicted).toBe(1)
    expect(report.sources_tracked).toBe(2)
    expect(report.events).toBe(3)
  })
})

describe("forEachLine", () => {
  const collect = (path: string): { readonly got: string[]; readonly counts: { lines: number; oversized: number } } => {
    const got: string[] = []
    const counts = forEachLine(path, (l) => got.push(l))
    return { got, counts }
  }

  it("delivers the last line of a file with no trailing newline", () => {
    const path = join(root, "a.log")
    writeFileSync(path, "a\nb\nc")
    expect(collect(path)).toEqual({ got: ["a", "b", "c"], counts: { lines: 3, oversized: 0 } })
  })

  it("carries a line across a chunk boundary", () => {
    const path = join(root, "b.log")
    writeFileSync(path, `${"x".repeat(10)}\n${"a".repeat(8000)}\n${"y".repeat(8000)}\n`.repeat(5) + `${"z".repeat(100)}\n`)
    const { got, counts } = collect(path)
    expect(counts).toEqual({ lines: 16, oversized: 0 })
    expect(got.every((l) => l.length === 10 || l.length === 8000 || l.length === 100)).toBe(true)
    expect(got[15]).toBe("z".repeat(100))
  })

  it("drops and counts a 1 MiB single line without delivering it", () => {
    const path = join(root, "c.log")
    writeFileSync(path, `${"x".repeat(1 << 20)}\nafter\n${"q".repeat(1 << 20)}`)
    expect(collect(path)).toEqual({ got: ["after"], counts: { lines: 1, oversized: 2 } })
  })
})

describe("runMonitorCommand", () => {
  type Captured = { readonly out: string[]; readonly err: string[]; readonly recorded: LedgerEvent[] }
  const cap = (): Captured => ({ out: [], err: [], recorded: [] })
  const exec = (args: readonly string[], c: Captured): number =>
    runMonitorCommand(
      args,
      { stdout: (l) => c.out.push(l), stderr: (l) => c.err.push(l) },
      (e) => c.recorded.push(e)
    )

  const attackLog = (): string => {
    const lines: string[] = []
    for (let s = 0; s < 5; s++) lines.push(clf(ATTACKER, clfAt(s), "GET /admin HTTP/1.1", 403, RECON_UA))
    for (let i = 0; i < 12; i++) lines.push(clf(ATTACKER, clfAt(10 + i), `GET /admin/v${i % 6} HTTP/1.1`, 403, RECON_UA))
    for (let i = 0; i < 25; i++) lines.push(clf(ATTACKER, clfAt(30 + i), `GET /static/c${i}.js?v=1 HTTP/1.1`, 200, RECON_UA))
    lines.push("not a log line")
    return `${lines.join("\n")}\n`
  }

  it("returns 2 for no file, a missing file and an unknown flag", () => {
    const c = cap()
    expect(exec([], c)).toBe(2)
    expect(exec(["--nope", join(root, "x.log")], c)).toBe(2)
    expect(exec([join(root, "missing.log")], c)).toBe(2)
    expect(c.err.length).toBe(3)
    expect(c.out).toEqual([])
  })

  it("returns 0 for a benign log", () => {
    const path = join(root, "benign.log")
    const lines = Array.from({ length: 40 }, (_, i) => clf("203.0.113.9", clfAt(i), `GET /page/${i} HTTP/1.1`, 200, BROWSER))
    writeFileSync(path, `${lines.join("\n")}\n`)
    const c = cap()
    expect(exec([path], c)).toBe(0)
    expect(c.recorded).toEqual([])
    expect(c.out.at(-1)).toContain("40 lines read")
  })

  it("returns 1 with signals and records them without the raw source", () => {
    const path = join(root, "attack.log")
    writeFileSync(path, attackLog())
    const c = cap()
    expect(exec([path], c)).toBe(1)
    const rules = c.recorded.map((e) => e.subject).sort()
    expect(rules).toEqual(["bundle-sweep", "persistence-after-denial", "ua-indicator"])
    for (const e of c.recorded) {
      expect(e.type).toBe("signal")
      expect(JSON.stringify(e)).not.toContain(ATTACKER)
    }
    expect(c.out.some((l) => l.startsWith("persistence-after-denial high") && l.includes(ATTACKER))).toBe(true)
    expect(c.out.at(-1)).toContain("43 lines read, 42 events parsed, 1 lines skipped")
  })

  it("emits one JSON object with --json", () => {
    const path = join(root, "attack.log")
    writeFileSync(path, attackLog())
    const c = cap()
    expect(exec(["--json", path], c)).toBe(1)
    expect(c.out).toHaveLength(1)
    const parsed = JSON.parse(c.out[0] ?? "") as { report: { signals: unknown[] }; lines: number; skipped: number }
    expect(parsed.lines).toBe(43)
    expect(parsed.skipped).toBe(1)
    expect(parsed.report.signals).toHaveLength(3)
  })

  it("prints no ESC byte for a line whose User-Agent or source carries an escape sequence", () => {
    const path = join(root, "esc.log")
    const hostile = clf(`\u001b[2J${ATTACKER}`, clfAt(0), "GET / HTTP/1.1", 200, "\u001b[31mspa-api-recon\u001b[0m")
    writeFileSync(path, `${hostile}\n`)
    for (const args of [[path], ["--json", path]]) {
      const c = cap()
      expect(exec(args, c)).toBe(1)
      const printed = [...c.out, ...c.err].join("\n")
      expect(printed).not.toContain("\u001b")
      expect(printed).toContain(ATTACKER)
    }
  })
})

describe("bounds on what a hostile log can make the monitor keep", () => {
  it("stops storing signals at maxSignals and counts the rest", () => {
    const c = new Correlator(undefined, { maxSignals: 2 })
    for (let i = 0; i < 5; i++) c.push(ev(i, `198.51.100.${i}`, "/", 200, RECON_UA))
    const report = c.finish()
    expect(report.signals).toHaveLength(2)
    expect(report.signals_dropped).toBe(3)
  })

  it("counts a signal dropped at the cap once, however many of its events follow", () => {
    const c = new Correlator(undefined, { maxSignals: 1 })
    c.push(ev(0, "198.51.100.1", "/", 200, RECON_UA))
    for (let i = 1; i <= 5; i++) c.push(ev(i, "198.51.100.2", "/", 200, RECON_UA))
    const report = c.finish()
    expect(report.signals).toHaveLength(1)
    expect(report.signals_dropped).toBe(1)
  })

  it("still counts repeats of a stored signal once the cap is reached", () => {
    const c = new Correlator(undefined, { maxSignals: 1 })
    c.push(ev(0, "198.51.100.1", "/", 200, RECON_UA))
    c.push(ev(1, "198.51.100.2", "/", 200, RECON_UA))
    c.push(ev(2, "198.51.100.1", "/", 200, RECON_UA))
    const report = c.finish()
    expect(report.signals.map((s) => s.count)).toEqual([2])
    expect(report.signals_dropped).toBe(1)
  })

  it("matches a very long target by its hash, so persistence still fires and the path is not kept", () => {
    const long = (i: number): string => `/admin/${String(i).repeat(300)}`
    const events: AccessEvent[] = []
    for (let s = 0; s < 5; s++) events.push(ev(s, ATTACKER, "/admin", 403))
    for (let i = 0; i < 12; i++) events.push(ev(10 + i, ATTACKER, long(i % 6), 403))
    expect(run(events).map((s) => s.rule)).toEqual(["persistence-after-denial"])
  })

  it("writes at most 50 signals to the record, the most severe first, then one overflow marker", () => {
    const path = join(root, "many.log")
    const lines: string[] = []
    for (let i = 0; i < 60; i++) lines.push(clf(`198.51.100.${i}`, clfAt(i), "GET / HTTP/1.1", 200, "artex-selfupdate"))
    lines.push(clf(ATTACKER, clfAt(61), "GET / HTTP/1.1", 200, RECON_UA))
    writeFileSync(path, `${lines.join("\n")}\n`)
    const recorded: LedgerEvent[] = []
    const out: string[] = []
    expect(runMonitorCommand([path], { stdout: (l) => out.push(l), stderr: () => undefined }, (e) => recorded.push(e))).toBe(1)
    expect(recorded).toHaveLength(51)
    expect(recorded[0]?.data["severity"]).toBe("high")
    expect(recorded[50]).toMatchObject({ type: "signal", subject: "monitor-overflow", data: { omitted: 11 } })
    expect(out.at(-1)).toContain("61 signals")
  })
})

describe("Correlator: input the attacker shapes", () => {
  // Measured against the same denials spread thin, in the same process, so the verdict does not depend on how fast the machine is.
  it("a long run of denials costs the same whether 60 or 60,000 of them sit in the window", { timeout: 60_000 }, () => {
    const cost = (gapMs: number): number => {
      const c = new Correlator()
      const started = performance.now()
      for (let i = 0; i < 80_000; i++) c.push({ ts_ms: T0 + i * gapMs, source: ATTACKER, method: "GET", path: "/login", status: 429, ua: BROWSER })
      expect(c.finish().events).toBe(80_000)
      return performance.now() - started
    }
    let dense = Infinity
    let thin = Infinity
    for (let run = 0; run < 3; run++) {
      // One source answered 429 a hundred times a second: the ten-minute window fills to 60,000 denials and stays full.
      dense = Math.min(dense, cost(10))
      // The same source answered 429 once every ten seconds: the window holds 60.
      thin = Math.min(thin, cost(10_000))
    }
    // Measured in this test: 0.9 to 1.1 times as much; with every denial in the window kept and expired one at a time, 6.5 to 7.2 times.
    expect(dense, `thin ${thin.toFixed(0)} ms, dense ${dense.toFixed(0)} ms`).toBeLessThan(thin * 3)
  })

  it("a flood of denials is still reported as persistence", () => {
    const events: AccessEvent[] = []
    for (let i = 0; i < 20_000; i++) events.push({ ts_ms: T0 + i * 10, source: ATTACKER, method: "GET", path: `/p${i % 9}`, status: 429, ua: BROWSER })
    expect(run(events).map((s) => s.rule)).toEqual(["persistence-after-denial"])
  })

  it("a source denied more often than it keeps marks for, then quiet, then probing, is still persistence after denial", () => {
    // 40 denials ten seconds apart, then a pause: at t=900 the ten denials from t=300 to t=390 are still inside the window.
    const denials = Array.from({ length: 40 }, (_, i) => ev(i * 10, ATTACKER, "/admin", 403))
    const probes = Array.from({ length: 12 }, (_, i) => ev(900 + i, ATTACKER, `/admin/v${i % 6}`, 404))
    expect(run([...denials, ...probes]).map((s) => s.rule)).toEqual(["persistence-after-denial"])
  })

  it("an older log read after a newer one does not join yesterday's requests to today's denials", () => {
    const day = 86_400
    const today = [0, 10, 20, 30, 40].map((s) => ev(s, ATTACKER, "/api/me", 401))
    const yesterday = Array.from({ length: 12 }, (_, i) => ev(-day + i * 3600, ATTACKER, `/page-${i % 6}`))
    expect(run([...today, ...yesterday])).toEqual([])
    expect(run([...yesterday, ...today])).toEqual([])
  })

  it("an older log read after a newer one does not turn a day of single script fetches into a sweep", () => {
    const day = 86_400
    const today = [ev(0, ATTACKER, "/app.js")]
    const yesterday = Array.from({ length: 30 }, (_, i) => ev(-day + i * 1800, ATTACKER, `/static/chunk-${i}.js`))
    expect(run([...today, ...yesterday])).toEqual([])
  })

  it("a real sweep in the older log is still found after the newer log was read", () => {
    const day = 86_400
    const today = [ev(0, ATTACKER, "/app.js")]
    const sweep = Array.from({ length: 30 }, (_, i) => ev(-day + i, ATTACKER, `/static/chunk-${i}.js`))
    expect(run([...today, ...sweep]).map((s) => s.rule)).toEqual(["bundle-sweep"])
  })

  it("says how many events arrived from an earlier stretch of time", () => {
    const c = new Correlator(undefined, { reorder: 0 })
    c.push(ev(0, ATTACKER, "/a"))
    c.push(ev(-86_400, ATTACKER, "/b"))
    expect(c.finish().time_resets).toBe(1)
  })
})

// `reorder: 0` takes each event as it arrives, which is what an event further back than the monitor reorders meets.
describe.each([
  ["within what it reorders: put in its place", undefined, 0],
  ["further back than it reorders: that source starts over and the step back is counted", { reorder: 0 }, 1],
])("Correlator: an event earlier than the newest one seen for its source, %s", (_name, opts, resets) => {
  it("two 13-script bursts five minutes apart, read newest first, are not a 25-script sweep", () => {
    const c = new Correlator(undefined, opts)
    for (let i = 0; i < 13; i++) c.push(ev(600 + i, ATTACKER, `/static/new-${i}.js`))
    for (let i = 0; i < 13; i++) c.push(ev(300 + i, ATTACKER, `/static/old-${i}.js`))
    const report = c.finish()
    expect(report.signals).toEqual([])
    expect(report.time_resets).toBe(resets)
  })

  it("requests made before the denials are not persistence after denial", () => {
    const c = new Correlator(undefined, opts)
    for (let i = 0; i < 5; i++) c.push(ev(600 + i, ATTACKER, "/admin", 403))
    for (let i = 0; i < 10; i++) c.push(ev(60 + i, ATTACKER, `/page-${i % 5}`))
    const report = c.finish()
    expect(report.signals).toEqual([])
    expect(report.time_resets).toBe(resets)
  })

  it("one second back is never moved forward", () => {
    const c = new Correlator(undefined, opts)
    c.push(ev(10, ATTACKER, "/a"))
    c.push(ev(9, ATTACKER, "/b"))
    c.push(ev(9, ATTACKER, "/c"))
    expect(c.finish().time_resets).toBe(resets)
  })
})

describe("Correlator: lines a little out of time order are put in their place", () => {
  // A server that stamps the start of a request and writes the line when it ends leaves overlapping requests out of order.
  it("a sweep written a second or two out of order is one sweep, and nothing is counted as a step back", () => {
    const c = new Correlator()
    for (let i = 0; i < 25; i++) c.push(ev(i % 2 === 0 ? i + 2 : i - 1, ATTACKER, `/static/chunk-${i}.js`))
    const report = c.finish()
    expect(report.signals.map((s) => s.rule)).toEqual(["bundle-sweep"])
    expect(report.time_resets).toBe(0)
  })

  it("denials then varied requests, with neighbouring lines swapped, are still persistence after denial", () => {
    const inOrder = [
      ...Array.from({ length: 5 }, (_, i) => ev(i, ATTACKER, "/admin", 403)),
      ...Array.from({ length: 12 }, (_, i) => ev(10 + i, ATTACKER, `/admin/v${i % 6}`, 404)),
    ]
    const c = new Correlator()
    for (let i = 0; i + 1 < inOrder.length; i += 2) for (const e of [inOrder[i + 1], inOrder[i]]) if (e) c.push(e)
    const last = inOrder.at(-1)
    if (last) c.push(last)
    const report = c.finish()
    expect(report.signals.map((s) => s.rule)).toEqual(["persistence-after-denial"])
    expect(report.time_resets).toBe(0)
  })

  it("a request stamped before the threshold denial but written after it does not count as after the denial", () => {
    const c = new Correlator()
    for (let i = 0; i < 5; i++) c.push(ev(100 + i, ATTACKER, "/admin", 403))
    for (let i = 0; i < 10; i++) c.push(ev(90 + (i % 5), ATTACKER, `/page-${i % 5}`))
    const report = c.finish()
    expect(report.signals).toEqual([])
    expect(report.time_resets).toBe(0)
  })

  it("an attack split across files read newest first is still found", () => {
    const older = join(root, "older.log")
    const newer = join(root, "newer.log")
    const deny = Array.from({ length: 5 }, (_, s) => clf(ATTACKER, clfAt(300 + s), "GET /admin HTTP/1.1", 403, BROWSER))
    const probe = Array.from({ length: 12 }, (_, i) => clf(ATTACKER, clfAt(420 + i), `GET /admin/v${i % 6} HTTP/1.1`, 404, BROWSER))
    writeFileSync(older, `${deny.join("\n")}\n`)
    writeFileSync(newer, `${probe.join("\n")}\n`)
    for (const files of [[older, newer], [newer, older]]) {
      const out: string[] = []
      expect(runMonitorCommand(files, { stdout: (l) => out.push(l), stderr: (l) => out.push(l) })).toBe(1)
      expect(out.some((l) => l.startsWith("persistence-after-denial high"))).toBe(true)
      expect(out.at(-1)).not.toContain("went back in time")
    }
  })

  it("a step back further than it reorders is counted, and that source starts over", () => {
    const c = new Correlator()
    c.push(ev(86_400, ATTACKER, "/a"))
    for (let i = 0; i < 2100; i++) c.push(ev(86_400 + i, `203.0.113.${i % 250}`, "/"))
    c.push(ev(0, ATTACKER, "/b"))
    expect(c.finish().time_resets).toBe(1)
  })

  it("the command exits 1 and says the look was partial when the input goes back further than it reorders", () => {
    const older = join(root, "older.log")
    const newer = join(root, "newer.log")
    const others = Array.from({ length: 2100 }, (_, i) => clf(`203.0.113.${i % 250}`, clfAt(601 + i), "GET / HTTP/1.1", 200, BROWSER))
    writeFileSync(newer, `${[clf(ATTACKER, clfAt(600), "GET / HTTP/1.1", 200, BROWSER), ...others].join("\n")}\n`)
    writeFileSync(older, `${clf(ATTACKER, clfAt(0), "GET / HTTP/1.1", 200, BROWSER)}\n`)
    const out: string[] = []
    const io = { stdout: (l: string): void => void out.push(l), stderr: (l: string): void => void out.push(l) }
    expect(runMonitorCommand([newer, older], io)).toBe(1)
    expect(out.at(-1)).toContain("(partial: the input went back in time 1 time(s)")
    out.length = 0
    expect(runMonitorCommand(["--json", newer, older], io)).toBe(1)
    expect((JSON.parse(out[0] ?? "{}") as { partial?: unknown }).partial).toEqual(["time-order"])
    out.length = 0
    expect(runMonitorCommand([older, newer], io)).toBe(0)
  })

  // Measured against the same log in order, in the same process, so the verdict does not depend on how fast the machine is.
  // The window is sixteen times the default so that a cost that grows with the window cannot hide in the noise.
  it("a log written newest first costs about what the same log costs in order", { timeout: 60_000 }, () => {
    const cost = (at: (i: number) => number): number => {
      const c = new Correlator(undefined, { reorder: 16_384 })
      const started = performance.now()
      for (let i = 0; i < 60_000; i++) c.push(ev(at(i), `203.0.113.${i % 250}`, "/"))
      expect(c.finish().events).toBe(60_000)
      return performance.now() - started
    }
    let inOrder = Infinity
    let reversed = Infinity
    for (let run = 0; run < 3; run++) {
      inOrder = Math.min(inOrder, cost((i) => i))
      reversed = Math.min(reversed, cost((i) => -i))
    }
    // Measured in this test: the heap costs 1.0 to 1.3 times as much in reverse; the sorted array it replaced, 14 to 24 times.
    expect(reversed, `in order ${inOrder.toFixed(0)} ms, reversed ${reversed.toFixed(0)} ms`).toBeLessThan(inOrder * 3)
  })
})

describe("runMonitorCommand: a partial look is not a clean result", () => {
  const attack = (referer: string, prefix: string): string => {
    const lines: string[] = []
    for (let i = 0; i < 40; i++) {
      const req = i < 5 ? "GET /admin HTTP/1.1" : `GET /admin/v${i} HTTP/1.1`
      lines.push(`${prefix}${ATTACKER} - - [${clfAt(i)}] "${req}" ${i < 5 ? 403 : 404} 0 "${referer}" "artex-enrich/1.0"`)
    }
    return `${lines.join("\n")}\n`
  }
  const monitor = (body: string, args: readonly string[] = []): { readonly code: number; readonly out: string[] } => {
    const path = join(root, "access.log")
    writeFileSync(path, body)
    const out: string[] = []
    const code = runMonitorCommand([...args, path], { stdout: (l) => out.push(l), stderr: (l) => out.push(l) })
    return { code, out }
  }
  const benign = (n: number): string[] =>
    Array.from({ length: n }, (_, i) => clf("203.0.113.9", clfAt(i), `GET /page/${i} HTTP/1.1`, 200, BROWSER))

  it("exits 1 when an attacker pads every line past the line limit, and says the lines were dropped", () => {
    const r = monitor(attack("r".repeat(MAX_LINE_BYTES), ""))
    expect(r.code).toBe(1)
    expect(r.out.at(-1)).toContain("0 events parsed")
    expect(r.out.at(-1)).toContain(`40 lines over ${MAX_LINE_BYTES} bytes were dropped`)
    expect(r.out.at(-1)).toContain("no event was parsed")
  })

  it("exits 1 when no line is in a supported format", () => {
    const r = monitor(attack("-", "shop.example:443 "))
    expect(r.code).toBe(1)
    expect(r.out.at(-1)).toContain("0 events parsed")
    expect(r.out.at(-1)).toContain("no event was parsed")
  })

  it("exits 1 when one oversized line was dropped from an otherwise clean log", () => {
    const lines = benign(40)
    lines.splice(20, 0, clf(ATTACKER, clfAt(20), "GET / HTTP/1.1", 200, "x".repeat(MAX_LINE_BYTES)))
    const r = monitor(`${lines.join("\n")}\n`)
    expect(r.code).toBe(1)
    expect(r.out.at(-1)).toContain("1 lines over")
  })

  it("exits 1 when sources were evicted", () => {
    const lines = Array.from({ length: 50_001 }, (_, i) =>
      clf(`10.${i >> 16}.${(i >> 8) & 255}.${i & 255}`, clfAt(0), "GET / HTTP/1.1", 200, BROWSER)
    )
    const r = monitor(`${lines.join("\n")}\n`)
    expect(r.code).toBe(1)
    expect(r.out.at(-1)).toContain("1 sources evicted (partial")
  }, 60_000) // parses a 50,001-line log (~0.2s alone, 5.2s under CI's parallel turbo load); vitest's 5s default trips

  it("exits 0 for an empty file and for a clean log with an unparsed line", () => {
    expect(monitor("").code).toBe(0)
    expect(monitor(`${[...benign(10), "not a log line"].join("\n")}\n`).code).toBe(0)
  })

  it("--json carries the oversized count and the reasons the look was partial, with no raw control character", () => {
    const r = monitor(attack("r".repeat(MAX_LINE_BYTES), ""), ["--json"])
    expect(r.code).toBe(1)
    expect(r.out).toHaveLength(1)
    const parsed = JSON.parse(r.out[0] ?? "") as { oversized: number; partial: string[] }
    expect(parsed.oversized).toBe(40)
    expect(parsed.partial).toEqual(["no-events-parsed", "oversized-lines-dropped"])
  })

  it("--json escapes control characters JSON.stringify leaves raw", () => {
    const r = monitor(`${clf(`${ATTACKER}\u009b2J`, clfAt(0), "GET / HTTP/1.1", 200, RECON_UA)}\n`, ["--json"])
    expect(r.code).toBe(1)
    expect(r.out[0]).not.toMatch(/[\u007f-\u009f]/)
    expect(r.out[0]).toContain(ATTACKER)
  })
})

describe("Correlator: memory a hostile log can make it hold", () => {
  setFlagsFromString("--expose-gc")
  const gc = runInNewContext("gc") as () => void
  const SOURCES = 200
  const PER_SOURCE = 200
  const DEFAULT_MAX_SOURCES = 50_000
  const pad = "r".repeat(7000)
  const ipv6 = (s: number): string => `2001:db8:ffff:ffff:ffff:ffff:${(s >> 8).toString(16)}:${(s & 255).toString(16)}`
  const hostile = (s: number, p: number): string =>
    `${ipv6(s)} - - [${clfAt(Math.floor(p / 10))}] "GET /${"é".repeat(50)}${s}x${p}.js?v=${p} HTTP/1.1" 403 0 "${pad}" "artex-enrich/1.0"`

  it("each source carrying padded lines, distinct two-byte scripts, denials and a tool User-Agent holds little enough that the source cap and the held events stay under 512 MB", () => {
    gc()
    const before = process.memoryUsage().heapUsed
    const c = new Correlator()
    for (let s = 0; s < SOURCES; s++) {
      for (let p = 0; p < PER_SOURCE; p++) {
        const parsed = parseAccessLine(hostile(s, p))
        if (parsed) c.push(parsed)
      }
    }
    gc()
    const withHeld = process.memoryUsage().heapUsed
    const report = c.finish()
    gc()
    const after = process.memoryUsage().heapUsed
    const perSource = (after - before) / SOURCES
    // Up to 1,024 events are held for reordering, each keeping its line alive. This run held that many; it is doubled for margin.
    const held = Math.max(0, withHeld - after) * 2
    expect(report.sources_tracked).toBe(SOURCES)
    expect(new Set(report.signals.map((s) => s.rule))).toEqual(new Set(["ua-indicator", "persistence-after-denial", "bundle-sweep"]))
    expect(held).toBeGreaterThan(0)
    expect(
      perSource * DEFAULT_MAX_SOURCES + held,
      `${(perSource / 1024).toFixed(1)} KB per source, ${(held / 2 ** 20).toFixed(1)} MB held`
    ).toBeLessThan(512 * 2 ** 20)
  }, 60_000)
})

describe("parseAccessLine: numeric timestamps", () => {
  const line = (ts: number): string => JSON.stringify({ ts, ip: ATTACKER, method: "GET", path: "/x", status: 200, ua: BROWSER })

  it("reads epoch seconds, with or without a fraction, as seconds", () => {
    expect(parseAccessLine(line(1_764_669_600))?.ts_ms).toBe(1_764_669_600_000)
    expect(parseAccessLine(line(1_764_669_600.123))?.ts_ms).toBe(1_764_669_600_123)
  })

  it("reads epoch milliseconds as they are", () => {
    expect(parseAccessLine(line(1_764_669_600_123))?.ts_ms).toBe(1_764_669_600_123)
  })

  it("reads epoch microseconds and nanoseconds", () => {
    expect(parseAccessLine(line(1_764_669_600_123_000))?.ts_ms).toBe(1_764_669_600_123)
    expect(parseAccessLine(line(1.764669600123e18))?.ts_ms).toBe(1_764_669_600_123)
  })

  it("one script an hour in an epoch-seconds log is not a sweep", () => {
    const c = new Correlator()
    for (let i = 0; i < 26; i++) {
      const parsed = parseAccessLine(JSON.stringify({ ts: 1_764_669_600 + i * 3600, ip: ATTACKER, method: "GET", path: `/static/route-${i}.js`, status: 200, ua: BROWSER }))
      if (parsed) c.push(parsed)
    }
    expect(c.finish().signals).toEqual([])
  })
})
