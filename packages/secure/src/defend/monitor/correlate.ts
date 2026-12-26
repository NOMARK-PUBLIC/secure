// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Correlation of access events into attack-agent signals (F-107 DEF-010).
//
// Intent: report, per source, behaviour characteristic of an autonomous attack agent:
// a known tool User-Agent, persistence after denial, and a sweep of script bundles.
// Failure Mode: a signal is a lead, never proof, and its absence proves nothing; when
// the source cap is reached the least recently seen source is evicted and counted,
// so a report with sources_evicted > 0 is partial.
// Validation: pnpm exec vitest run src/defend/__tests__/monitor.test.ts.
// Trust Boundary: every event field is attacker-controlled. Targets and scripts are
// kept only as map keys; the source is kept for the report (its first 256
// characters), and source_hash, over the whole source, is what a ledger may store.
// Invariants: memory and time are bounded whatever the log holds. Per source at most
// max(32, min_denials + min_requests_after) denial marks inside the window. Past that
// the oldest mark gives way to the newest, so persistence is judged over the window or
// the most recent 32 denials, whichever is shorter: exact whenever the window holds no
// more denials than that, and a flood is still reported. Per source
// only as many distinct targets and scripts as the two thresholds ask for (5 and 25
// by default; the least recent goes first, so each rule still fires exactly when its
// threshold is met, and a bundle-sweep count never exceeds its threshold). Every key
// is a fresh string of at most 64 characters (a longer path or source is kept as its
// sha256), so no kept key holds on to the log line it came from. At most maxSources
// sources (50,000 by default: under 512 MB with every source at its bounds) and
// maxSignals signals; evicted sources and dropped signals are counted in the report,
// a dropped signal once per source and rule while that source is tracked. Expiry is
// linear in the events.
// A server that stamps the start of a request and writes the line when it ends leaves
// overlapping requests out of order, so the newest 1,024 events are held in a heap and
// correlated oldest first (equal times in arrival order): an event up to 1,024 lines
// late is put in its place, at a cost of log(1,024) per event whatever order the log is
// in. The held events are the only ones that keep their log lines alive: at most 1,024
// lines of MAX_LINE_BYTES. Per source, an event
// that still arrives earlier than the newest one correlated starts that source over
// and is counted in time_resets: it is never moved forward in time, so input out of
// order cannot raise a signal its times do not support, and a report with
// time_resets > 0 is partial: some stretch of a source's events was correlated on its
// own.

import { sha256Hex } from "../../dlp/attest/hash.js"
import type { Severity } from "../types.js"
import type { AccessEvent } from "./access-log.js"
import { loadIndicators, matchUserAgent } from "./indicators.js"
import type { Indicators } from "./indicators.js"

export type Signal = {
  readonly rule: "ua-indicator" | "persistence-after-denial" | "bundle-sweep"
  readonly severity: Severity
  readonly source: string
  readonly source_hash: string
  readonly indicator: string | null
  readonly count: number
  readonly first_ts_ms: number
  readonly last_ts_ms: number
  readonly window_s: number
  readonly guidance: string
}

export type MonitorReport = {
  readonly events: number
  readonly signals: readonly Signal[]
  readonly sources_tracked: number
  readonly sources_evicted: number
  /** Signals that were raised after the signal cap was reached and are not in the list: one per source and rule. */
  readonly signals_dropped: number
  /** Times a source's events went back in time further than the correlator reorders. */
  readonly time_resets: number
}

const MIN_DENIAL_MARKS = 32
const MAX_KEY_CHARS = 64
const MAX_SOURCE_CHARS = 256
const DEFAULT_MAX_SOURCES = 50_000
const DEFAULT_MAX_SIGNALS = 10_000
// lazy: reordering is by position (an event up to this many lines late is put in its place), not by time;
// ceiling: a request that outlasts 1,024 later lines is a step back; upgrade trigger: logs that report
// time-order on their own long requests, then hold events by time instead.
const DEFAULT_REORDER_EVENTS = 1024

const GUIDANCE: Readonly<Record<Signal["rule"], string>> = {
  "ua-indicator":
    "A static identifier that an operator can change: treat a match as a lead, and its absence as meaning nothing.",
  "persistence-after-denial":
    "This class of agent reads a visible block as a cue to try variants: prefer uniform responses and rate shaping over a distinctive denial, and rotate any credential this source could have seen.",
  "bundle-sweep":
    "Every script chunk was fetched: treat every route and endpoint named in the bundles as known to this source, and rely on server-side authorisation."
}

type SourceState = {
  readonly key: string
  seq: number
  /** The newest event time seen for this source. */
  last: number
  /** Denials inside the window, oldest first, starting at `head`: time and seq side by side. */
  readonly denialTs: number[]
  readonly denialSeq: number[]
  head: number
  /** target -> seq of its last request, in ascending seq order */
  readonly targets: Map<string, number>
  /** script path -> ts of its last request, in ascending ts order */
  readonly scripts: Map<string, number>
  /** Rules whose signal for this source was dropped at the signal cap. */
  dropped: Set<string> | null
}

type MutableSignal = { -readonly [K in keyof Signal]: Signal[K] }

/** A held event and its arrival number, which orders events of equal time. */
type Held = { readonly ev: AccessEvent; readonly n: number }

function older(a: Held, b: Held): boolean {
  return a.ev.ts_ms < b.ev.ts_ms || (a.ev.ts_ms === b.ev.ts_ms && a.n < b.n)
}

function touch(map: Map<string, number>, key: string, value: number, max: number): void {
  map.delete(key)
  map.set(key, value)
  if (map.size > max) {
    const oldest = map.keys().next()
    if (!oldest.done) map.delete(oldest.value)
  }
}

/** A copy that shares no memory with the line it was cut from: a slice of a string can keep the whole line alive. */
function fresh(value: string): string {
  return Buffer.from(value, "utf16le").toString("utf16le")
}

/** A key is only ever compared for equality, so a long one is kept as its hash. */
function boundedKey(value: string): string {
  return value.length > MAX_KEY_CHARS ? sha256Hex(value) : fresh(value)
}

function dropBelow(map: Map<string, number>, min: number): void {
  for (const [key, value] of map) {
    if (value >= min) return
    map.delete(key)
  }
}

export class Correlator {
  private readonly indicators: Indicators
  private readonly maxSources: number
  private readonly maxDenials: number
  private readonly sources = new Map<string, SourceState>()
  private readonly signals = new Map<string, MutableSignal>()
  private readonly maxSignals: number
  private readonly reorder: number
  /** Events not yet correlated: a binary heap whose root is the oldest, so taking it costs log(held) whatever order the log is in. */
  private readonly held: Held[] = []
  private events = 0
  private evicted = 0
  private dropped = 0
  private resets = 0

  constructor(
    indicators: Indicators = loadIndicators(),
    opts?: { readonly maxSources?: number; readonly maxSignals?: number; readonly reorder?: number }
  ) {
    this.indicators = indicators
    this.maxSources = opts?.maxSources ?? DEFAULT_MAX_SOURCES
    this.maxSignals = opts?.maxSignals ?? DEFAULT_MAX_SIGNALS
    this.reorder = opts?.reorder ?? DEFAULT_REORDER_EVENTS
    const p = indicators.correlations.persistence_after_denial
    // Enough marks that, when the oldest give way, the denials after the threshold one alone meet min_requests_after.
    this.maxDenials = Math.max(MIN_DENIAL_MARKS, p.min_denials + p.min_requests_after)
  }

  push(ev: AccessEvent): void {
    this.events++
    if (this.reorder === 0) {
      this.correlate(ev)
      return
    }
    this.hold({ ev, n: this.events })
    if (this.held.length > this.reorder) {
      const oldest = this.release()
      if (oldest) this.correlate(oldest)
    }
  }

  private hold(item: Held): void {
    const h = this.held
    let i = h.length
    h.push(item)
    while (i > 0) {
      const up = (i - 1) >> 1
      const parent = h[up]
      if (parent === undefined || !older(item, parent)) break
      h[i] = parent
      i = up
    }
    h[i] = item
  }

  /** Removes and returns the oldest held event, or undefined when none is held. */
  private release(): AccessEvent | undefined {
    const h = this.held
    const top = h[0]
    const last = h.pop()
    if (top === undefined || last === undefined) return undefined
    if (h.length === 0) return top.ev
    let i = 0
    for (;;) {
      const l = 2 * i + 1
      const left = h[l]
      const right = h[l + 1]
      if (left === undefined) break
      const child = right !== undefined && older(right, left) ? l + 1 : l
      const next = child === l ? left : (right ?? left)
      if (!older(next, last)) break
      h[i] = next
      i = child
    }
    h[i] = last
    return top.ev
  }

  private correlate(ev: AccessEvent): void {
    const st = this.sourceState(ev.source)
    const seq = ++st.seq

    const ind = matchUserAgent(ev.ua, this.indicators)
    if (ind) this.raise("ua-indicator", ev, st, ind.severity, ind.id, 1, ev.ts_ms, 0)

    const p = this.indicators.correlations.persistence_after_denial
    const b = this.indicators.correlations.bundle_sweep
    const ts = ev.ts_ms
    if (ts < st.last) {
      st.denialTs.length = 0
      st.denialSeq.length = 0
      st.head = 0
      st.targets.clear()
      st.scripts.clear()
      this.resets++
    }
    st.last = ts

    const denialCutoff = ts - p.window_s * 1000
    while ((st.denialTs[st.head] ?? Infinity) < denialCutoff) st.head++
    // Expired marks are cut away in batches, so expiry costs the same however many denials one source piles up.
    if (st.head >= this.maxDenials && st.head * 2 >= st.denialTs.length) {
      st.denialTs.splice(0, st.head)
      st.denialSeq.splice(0, st.head)
      st.head = 0
    }
    if (p.denial_statuses.includes(ev.status)) {
      // Full: the oldest mark gives way, so the marks are always the newest denials inside the window.
      if (st.denialTs.length - st.head >= this.maxDenials) st.head++
      st.denialTs.push(ts)
      st.denialSeq.push(seq)
    }
    const thresholdSeq = st.denialSeq[st.head + p.min_denials - 1]
    // Only requests after the threshold denial count, so a source that was never denied holds no targets.
    if (thresholdSeq === undefined) st.targets.clear()
    else {
      if (seq > thresholdSeq) touch(st.targets, boundedKey(ev.path), seq, p.min_distinct_targets_after)
      dropBelow(st.targets, thresholdSeq + 1)
      const after = seq - thresholdSeq
      if (after >= p.min_requests_after && st.targets.size >= p.min_distinct_targets_after) {
        this.raise("persistence-after-denial", ev, st, "high", null, after, st.denialTs[st.head] ?? ts, p.window_s)
      }
    }

    const q = ev.path.indexOf("?")
    const script = q === -1 ? ev.path : ev.path.slice(0, q)
    if (script.endsWith(".js")) {
      dropBelow(st.scripts, ts - b.window_s * 1000)
      touch(st.scripts, boundedKey(script), ts, b.min_distinct_scripts)
      if (st.scripts.size >= b.min_distinct_scripts) {
        const first = st.scripts.values().next().value ?? ts
        this.raise("bundle-sweep", ev, st, "medium", null, st.scripts.size, first, b.window_s)
      }
    }
  }

  finish(): MonitorReport {
    for (let ev = this.release(); ev !== undefined; ev = this.release()) this.correlate(ev)
    const flagged = new Set<string>()
    for (const s of this.signals.values()) if (s.rule === "ua-indicator") flagged.add(s.source_hash)
    const signals = [...this.signals.values()].map(
      (s): Signal => (s.rule === "bundle-sweep" && flagged.has(s.source_hash) ? { ...s, severity: "high" } : { ...s })
    )
    return {
      events: this.events,
      signals,
      sources_tracked: this.sources.size,
      sources_evicted: this.evicted,
      signals_dropped: this.dropped,
      time_resets: this.resets
    }
  }

  private sourceState(source: string): SourceState {
    const key = boundedKey(source)
    let st = this.sources.get(key)
    if (st) {
      this.sources.delete(key)
    } else {
      st = {
        key,
        seq: 0,
        last: -Infinity,
        denialTs: [],
        denialSeq: [],
        head: 0,
        targets: new Map(),
        scripts: new Map(),
        dropped: null
      }
      if (this.sources.size >= this.maxSources) {
        const oldest = this.sources.keys().next()
        if (!oldest.done) this.sources.delete(oldest.value)
        this.evicted++
      }
    }
    this.sources.set(key, st)
    return st
  }

  private raise(
    rule: Signal["rule"],
    ev: AccessEvent,
    st: SourceState,
    severity: Severity,
    indicator: string | null,
    count: number,
    first_ts_ms: number,
    window_s: number
  ): void {
    const ruleKey = `${rule}\u0000${indicator ?? ""}`
    const key = `${ruleKey}\u0000${st.key}`
    const existing = this.signals.get(key)
    if (existing) {
      existing.count = rule === "ua-indicator" ? existing.count + count : Math.max(existing.count, count)
      existing.last_ts_ms = ev.ts_ms
      return
    }
    if (this.signals.size >= this.maxSignals) {
      st.dropped ??= new Set()
      if (!st.dropped.has(ruleKey)) {
        st.dropped.add(ruleKey)
        this.dropped++
      }
      return
    }
    this.signals.set(key, {
      rule,
      severity,
      source: fresh(ev.source.slice(0, MAX_SOURCE_CHARS)),
      source_hash: sha256Hex(ev.source),
      indicator,
      count,
      first_ts_ms,
      last_ts_ms: ev.ts_ms,
      window_s,
      guidance: GUIDANCE[rule]
    })
  }
}
