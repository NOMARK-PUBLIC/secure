// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"
import { afterEach, beforeEach, describe, expect, it } from "vitest"

import type { LedgerEvent } from "../types.js"
import { loadIndicators } from "../monitor/indicators.js"
import type { HostSnapshot, TriageReport } from "../monitor/host-triage.js"
import { collectHostSnapshot, envFlags, parseProcNetTcp, runTriageCommand, triageHost } from "../monitor/host-triage.js"

const HOST = loadIndicators().host
const CANARY_NAME = ["API", "KEY"].join("_")
const CANARY_VALUE = ["canary", "9f8e7d6c5b4a", "39281706"].join("-")
const STATIC_LINE = "whoever runs the tool can alter each of these fixed indicators, so finding none proves nothing"

let root = ""

beforeEach((): void => {
  root = mkdtempSync(join(tmpdir(), "nomark-defend-"))
})

afterEach((): void => {
  rmSync(root, { recursive: true, force: true })
})

const TCP_HEADER =
  "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
const TCP_FIXTURE = [
  TCP_HEADER,
  "   0: 0100007F:2254 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0",
  "   1: 0100007F:2254 0100007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 12346 1 0000000000000000 20 4 30 10 -1",
  "   2: garbage-row 0A",
  ""
].join("\n")

function environ(vars: Readonly<Record<string, string>>): Buffer {
  return Buffer.from(Object.entries(vars).map(([k, v]) => `${k}=${v}\0`).join(""))
}

function snapshot(over: Partial<HostSnapshot> = {}): HostSnapshot {
  return {
    platform: "linux",
    listeners: [],
    processes: [],
    processes_unreadable: 0,
    artefacts: [],
    searched: ["/srv"],
    roots_unread: 0,
    ...over
  }
}

const CA_PATH = `/tmp/x/traffic/_ca/${HOST.ca_filename}`

describe("parseProcNetTcp", () => {
  it("returns the IPv4 listener only, skipping non-listening and malformed rows", () => {
    expect(parseProcNetTcp(TCP_FIXTURE)).toEqual([{ address: "127.0.0.1", port: 8788 }])
  })

  it("returns IPv6 addresses as lowercase hex, with all zeros as ::", () => {
    const text = [
      TCP_HEADER,
      "   0: 00000000000000000000000000000000:2253 00000000000000000000000000000000:0000 0A 0 0 0 0 0 1",
      "   1: 0000000000000000FFFF00000100007F:2254 00000000000000000000000000000000:0000 0A 0 0 0 0 0 1"
    ].join("\n")
    expect(parseProcNetTcp(text)).toEqual([
      { address: "::", port: 8787 },
      { address: "0000000000000000ffff00000100007f", port: 8788 }
    ])
  })
})

describe("envFlags", () => {
  it("flags a proxy variable by name", () => {
    expect(envFlags(environ({ HTTPS_PROXY: "http://127.0.0.1:8788", PATH: "/bin" }), HOST)).toEqual({
      proxy_env: true,
      mitm_ca_env: false
    })
  })

  it("flags a CA variable whose value ends with the CA file name", () => {
    expect(envFlags(environ({ SSL_CERT_FILE: CA_PATH }), HOST)).toEqual({ proxy_env: false, mitm_ca_env: true })
  })

  it("flags both", () => {
    expect(envFlags(environ({ http_proxy: "x", NODE_EXTRA_CA_CERTS: CA_PATH }), HOST)).toEqual({
      proxy_env: true,
      mitm_ca_env: true
    })
  })

  it("does not flag a CA variable pointing somewhere else, or the CA file name under another variable", () => {
    expect(
      envFlags(environ({ SSL_CERT_FILE: "/etc/ssl/certs/ca-certificates.crt", OTHER: CA_PATH }), HOST)
    ).toEqual({ proxy_env: false, mitm_ca_env: false })
  })

  it("flags nothing for an empty environ", () => {
    expect(envFlags(Buffer.alloc(0), HOST)).toEqual({ proxy_env: false, mitm_ca_env: false })
  })
})

function buildProc(): string {
  const proc = join(root, "proc")
  mkdirSync(join(proc, "net"), { recursive: true })
  writeFileSync(join(proc, "net", "tcp"), TCP_FIXTURE)
  mkdirSync(join(proc, "101"))
  writeFileSync(
    join(proc, "101", "environ"),
    environ({ HTTPS_PROXY: "http://127.0.0.1:8788", SSL_CERT_FILE: CA_PATH, [CANARY_NAME]: CANARY_VALUE })
  )
  mkdirSync(join(proc, "202"))
  writeFileSync(join(proc, "202", "environ"), environ({ PATH: "/bin", [CANARY_NAME]: CANARY_VALUE }))
  mkdirSync(join(proc, "303"))
  mkdirSync(join(proc, "self"))
  return proc
}

describe("collectHostSnapshot", () => {
  it("reads a fake procRoot: listeners, flagged processes, unreadable count", () => {
    const procRoot = buildProc()
    const estate = join(root, "estate")
    mkdirSync(estate)
    const snap = collectHostSnapshot({ searchRoots: [estate], procRoot, platform: "linux" }, HOST)
    expect(snap).toEqual({
      platform: "linux",
      listeners: [{ address: "127.0.0.1", port: 8788 }],
      processes: [{ pid: 101, proxy_env: true, mitm_ca_env: true }],
      processes_unreadable: 1,
      artefacts: [],
      searched: [estate],
      roots_unread: 0
    })
  })

  it("gives listeners null when neither tcp table can be read", () => {
    const procRoot = join(root, "proc")
    mkdirSync(procRoot)
    expect(collectHostSnapshot({ searchRoots: [], procRoot, platform: "linux" }, HOST).listeners).toBeNull()
  })

  it("never carries an environment value into the snapshot or the report", () => {
    const procRoot = buildProc()
    const snap = collectHostSnapshot({ searchRoots: [root], procRoot, platform: "linux" }, HOST)
    const report = triageHost(snap, HOST)
    for (const text of [JSON.stringify(snap), JSON.stringify(report)]) {
      expect(text).not.toContain(CANARY_VALUE)
      expect(text).not.toContain(CA_PATH)
      expect(text).not.toContain("http://127.0.0.1:8788")
    }
  })

  it("finds artefacts under <root>/<path> and <root>/data/<path>", () => {
    const [caPath, indexPath] = HOST.data_paths
    if (caPath === undefined || indexPath === undefined) throw new Error("indicator data_paths changed")
    const a = join(root, "a")
    const b = join(root, "b")
    mkdirSync(join(a, caPath, ".."), { recursive: true })
    writeFileSync(join(a, caPath), "")
    mkdirSync(join(b, "data", indexPath, ".."), { recursive: true })
    writeFileSync(join(b, "data", indexPath), "")
    const snap = collectHostSnapshot({ searchRoots: [a, b], platform: "darwin" }, HOST)
    expect(snap.artefacts).toEqual([join(a, caPath), join(b, "data", indexPath)])
    expect(snap.searched).toEqual([a, b])
  })

  it("on a non-linux platform reads no listeners or processes, and finding nothing is skipped", () => {
    const snap = collectHostSnapshot({ searchRoots: [root], procRoot: buildProc(), platform: "darwin" }, HOST)
    expect(snap.listeners).toBeNull()
    expect(snap.processes).toEqual([])
    expect(snap.processes_unreadable).toBe(0)
    expect(triageHost(snap, HOST).verdict).toBe("skipped")
  })
})

function indicators(report: TriageReport): string[] {
  return report.hits.map((h) => `${h.indicator}:${h.severity}`)
}

describe("triageHost", () => {
  it("a listener on the proxy port is a high hit and suspected", () => {
    const r = triageHost(snapshot({ listeners: [{ address: "127.0.0.1", port: HOST.proxy_port }] }), HOST)
    expect(indicators(r)).toEqual(["recording-proxy-port:high"])
    expect(r.verdict).toBe("suspected")
  })

  it("a process with proxy and CA env is high; the detail names the pid only", () => {
    const r = triageHost(snapshot({ processes: [{ pid: 4242, proxy_env: true, mitm_ca_env: true }] }), HOST)
    expect(indicators(r)).toEqual(["process-proxy-and-ca:high"])
    expect(r.hits[0]?.detail).toContain("4242")
    expect(r.verdict).toBe("suspected")
  })

  it("two medium hits are suspected", () => {
    const r = triageHost(
      snapshot({
        listeners: [{ address: "::", port: HOST.server_port }],
        processes: [{ pid: 7, proxy_env: false, mitm_ca_env: true }]
      }),
      HOST
    )
    expect(indicators(r)).toEqual(["server-port:medium", "process-ca:medium"])
    expect(r.verdict).toBe("suspected")
  })

  it("one medium hit is partial, with the lead line", () => {
    const r = triageHost(snapshot({ artefacts: [CA_PATH] }), HOST)
    expect(indicators(r)).toEqual(["ca-artefact:medium"])
    expect(r.verdict).toBe("partial")
    expect(r.coverage).toContain("one medium indicator: a lead, not a finding")
  })

  it("a non-CA artefact is a data-artefact", () => {
    const r = triageHost(snapshot({ artefacts: ["/srv/traffic/_index/index.sqlite", CA_PATH] }), HOST)
    expect(indicators(r)).toEqual(["data-artefact:medium", "ca-artefact:medium"])
    expect(r.verdict).toBe("suspected")
  })

  it("a process with proxy env alone is not a hit", () => {
    const r = triageHost(snapshot({ processes: [{ pid: 9, proxy_env: true, mitm_ca_env: false }] }), HOST)
    expect(r.hits).toEqual([])
    expect(r.verdict).toBe("no-indicators")
  })

  it("no hits and a full look is no-indicators, still with the static line", () => {
    const r = triageHost(snapshot({ listeners: [{ address: "127.0.0.1", port: 22 }] }), HOST)
    expect(r.verdict).toBe("no-indicators")
    expect(r.coverage).toContain(STATIC_LINE)
  })

  it("no hits with an unreadable listener table is partial", () => {
    expect(triageHost(snapshot({ listeners: null }), HOST).verdict).toBe("partial")
  })

  it("no hits with unreadable processes is partial and says how many", () => {
    const r = triageHost(snapshot({ processes_unreadable: 3 }), HOST)
    expect(r.verdict).toBe("partial")
    expect(r.coverage.some((l) => l.includes("3"))).toBe(true)
  })

  it("no hits on a non-linux platform is skipped", () => {
    const r = triageHost(snapshot({ platform: "win32", listeners: null }), HOST)
    expect(r.verdict).toBe("skipped")
    expect(r.coverage).toContain(STATIC_LINE)
  })
})

type Captured = { readonly out: string[]; readonly err: string[]; readonly events: LedgerEvent[] }

function run(
  args: readonly string[],
  snap: HostSnapshot
): { readonly code: number; readonly cap: Captured; readonly roots: string[][] } {
  const cap: Captured = { out: [], err: [], events: [] }
  const roots: string[][] = []
  const code = runTriageCommand(
    args,
    { stdout: (l) => cap.out.push(l), stderr: (l) => cap.err.push(l) },
    (e) => cap.events.push(e),
    {
      collect: (r) => {
        roots.push([...r])
        return snap
      },
      cwd: "/work"
    }
  )
  return { code, cap, roots }
}

describe("runTriageCommand", () => {
  it("returns 0 only for no-indicators and defaults the root to cwd", () => {
    const { code, cap, roots } = run([], snapshot())
    expect(code).toBe(0)
    expect(roots).toEqual([["/work"]])
    expect(cap.out.join("\n")).toContain("no-indicators")
  })

  it("returns 1 for suspected, partial and skipped", () => {
    expect(run([], snapshot({ listeners: [{ address: "127.0.0.1", port: HOST.proxy_port }] })).code).toBe(1)
    expect(run([], snapshot({ listeners: null })).code).toBe(1)
    expect(run([], snapshot({ platform: "darwin", listeners: null })).code).toBe(1)
  })

  it("returns 2 for a bad flag", () => {
    const { code, cap, roots } = run(["--nope"], snapshot())
    expect(code).toBe(2)
    expect(cap.err.length).toBeGreaterThan(0)
    expect(roots).toEqual([])
  })

  it("passes every --root and prints one JSON object with --json", () => {
    const { code, cap, roots } = run(["--json", "--root", "/a", "--root", "/b"], snapshot({ artefacts: [CA_PATH] }))
    expect(code).toBe(1)
    expect(roots).toEqual([["/a", "/b"]])
    expect(cap.out).toHaveLength(1)
    const parsed = JSON.parse(cap.out[0] ?? "") as TriageReport
    expect(parsed.verdict).toBe("partial")
    expect(parsed.hits).toHaveLength(1)
  })

  it("prints no raw C1 control in --json, and the line still parses to the report", () => {
    const hostile = `/srv/x\u009b2J\u009d0;T\u009c/${HOST.ca_filename}`
    const { cap } = run(["--json"], snapshot({ artefacts: [hostile] }))
    expect(cap.out).toHaveLength(1)
    expect(cap.out[0]).not.toMatch(/[\u007f-\u009f]/)
    const parsed = JSON.parse(cap.out[0] ?? "") as TriageReport
    expect(parsed.hits[0]?.detail).toBe(hostile)
  })

  it("records a signal with the verdict and counts", () => {
    const snap = snapshot({
      listeners: [{ address: "127.0.0.1", port: HOST.proxy_port }],
      processes: [{ pid: 5, proxy_env: false, mitm_ca_env: true }]
    })
    const { cap } = run([], snap)
    expect(cap.events).toEqual([
      { type: "signal", subject: "host-triage", data: { verdict: "suspected", hits: 2, high: 1 } }
    ])
  })
})

describe("one server is one lead", () => {
  it("counts a port bound on IPv4 and IPv6 once, so a dual-stack server on the server port is a lead, not suspected", () => {
    const r = triageHost(
      snapshot({ listeners: [{ address: "0.0.0.0", port: HOST.server_port }, { address: "::", port: HOST.server_port }] }),
      HOST
    )
    expect(indicators(r)).toEqual(["server-port:medium"])
    expect(r.verdict).toBe("partial")
  })

  it("says that only processes this user can see were examined", () => {
    expect(triageHost(snapshot(), HOST).coverage).toContain("only processes visible to this user were examined")
  })

  it("reports a host it could not examine as exit 1, never as a crash or a clean result", () => {
    const out: string[] = []
    const err: string[] = []
    const events: LedgerEvent[] = []
    const code = runTriageCommand(
      [],
      { stdout: (l) => out.push(l), stderr: (l) => err.push(l) },
      (e) => events.push(e),
      {
        collect: () => {
          throw new Error("EACCES: /proc")
        },
        cwd: "/work"
      }
    )
    expect(code).toBe(1)
    expect(err.join("\n")).toContain("could not be examined")
    expect(out).toEqual([])
    expect(events).toEqual([{ type: "signal", subject: "host-triage", data: { verdict: "skipped", hits: 0, high: 0 } }])
  })
})

describe("a search root that could not be looked in is not a clean look", () => {
  function cleanProc(): string {
    const proc = join(root, "cleanproc")
    mkdirSync(join(proc, "net"), { recursive: true })
    writeFileSync(join(proc, "net", "tcp"), `${TCP_HEADER}\n`)
    return proc
  }

  it("a root that does not exist is counted, named in coverage, and makes the verdict partial", () => {
    const missing = join(root, "definitely-not-here")
    const snap = collectHostSnapshot({ searchRoots: [missing], procRoot: cleanProc(), platform: "linux" }, HOST)
    expect(snap.roots_unread).toBe(1)
    const report = triageHost(snap, HOST)
    expect(report.verdict).toBe("partial")
    expect(report.coverage).toContain("1 of 1 search root(s) are missing or could not be read")
  })

  it("a root that exists and holds nothing is still a full look", () => {
    const estate = join(root, "estate")
    mkdirSync(estate)
    const snap = collectHostSnapshot({ searchRoots: [estate], procRoot: cleanProc(), platform: "linux" }, HOST)
    expect(snap.roots_unread).toBe(0)
    expect(triageHost(snap, HOST).verdict).toBe("no-indicators")
  })

  it("the command exits 1 for a mistyped --root instead of reporting no indicators", () => {
    const procRoot = cleanProc()
    const out: string[] = []
    const code = runTriageCommand(["--root", join(root, "nope")], { stdout: (l) => out.push(l), stderr: () => undefined }, undefined, {
      collect: (r) => collectHostSnapshot({ searchRoots: r, procRoot, platform: "linux" }, HOST),
    })
    expect(out.join("\n")).toContain("verdict: partial")
    expect(code).toBe(1)
  })
})

describe("the defender opens no socket", () => {
  const here = dirname(fileURLToPath(import.meta.url))
  const sources = (readdirSync(join(here, ".."), { recursive: true }) as string[])
    .filter((f) => f.endsWith(".ts") && !f.includes("__tests__"))
    .sort()

  it("no module under src/defend imports a network module or calls fetch", () => {
    expect(sources.length).toBeGreaterThan(20)
    const offenders = sources.filter((f) =>
      /from "node:(net|http|https|http2|dgram|tls|dns)"|\bfetch\(|\bWebSocket\b/.test(readFileSync(join(here, "..", f), "utf8")),
    )
    expect(offenders).toEqual([])
  })

  it("only the key-hygiene check starts a process, and only git", () => {
    const spawners = sources.filter((f) => /node:child_process/.test(readFileSync(join(here, "..", f), "utf8")))
    expect(spawners).toEqual(["checks/key-hygiene.ts"])
    const calls = readFileSync(join(here, "..", "checks/key-hygiene.ts"), "utf8").match(/spawnSync\(\s*"[^"]*"/g) ?? []
    expect(calls.length).toBeGreaterThan(0)
    expect([...new Set(calls.map((c) => c.replace(/\s/g, "")))]).toEqual(['spawnSync("git"'])
  })
})
