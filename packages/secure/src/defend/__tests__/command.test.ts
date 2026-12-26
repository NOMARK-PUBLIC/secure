// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { execFileSync } from "node:child_process"
import { createHash } from "node:crypto"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, utimesSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { afterEach, describe, expect, it } from "vitest"
import { attestMemory, verifyMemory } from "../../memory/attest.js"
import { memoryKeyPath } from "../../memory/key.js"
import { runDefendCommand } from "../command.js"
import type { DefendDeps } from "../command.js"
import { defendDir, lockRecord, statePath, weaknessId } from "../graph.js"
import { ledgerPath, readLedger, verifyLedger } from "../ledger.js"
import { LOCK_FILENAME } from "../types.js"

const KEY = ".nomark/private/memory-integrity.key"
const roots: string[] = []

afterEach(() => {
  for (const r of roots.splice(0)) rmSync(r, { recursive: true, force: true })
})

function put(root: string, rel: string, body = "x", mode?: number): string {
  const p = join(root, rel)
  mkdirSync(dirname(p), { recursive: true })
  writeFileSync(p, body)
  if (mode !== undefined) chmodSync(p, mode)
  return p
}

function estate(): string {
  const root = mkdtempSync(join(tmpdir(), "nomark-defend-"))
  roots.push(root)
  const git = (...args: string[]): void => {
    execFileSync("git", ["-c", "commit.gpgsign=false", ...args], { cwd: root, stdio: "ignore" })
  }
  git("init", "-q")
  git("config", "user.email", "defend@test.invalid")
  git("config", "user.name", "defend test")
  put(root, ".gitignore", ".nomark/private/\n")
  git("add", "--", ".gitignore")
  git("commit", "-q", "-m", "t")
  mkdirSync(join(root, ".nomark/private"), { recursive: true })
  chmodSync(join(root, ".nomark/private"), 0o700)
  return root
}

type Out = { readonly code: number; readonly out: string; readonly err: string }

function run(root: string, args: readonly string[], over: Partial<DefendDeps> = {}): Out {
  const out: string[] = []
  const err: string[] = []
  const code = runDefendCommand(
    args,
    { stdout: (l) => out.push(l), stderr: (l) => err.push(l) },
    { root, env: {}, isTTY: true, now: () => new Date(), platform: "linux", ...over },
  )
  return { code, out: out.join("\n"), err: err.join("\n") }
}

function mode(p: string): number {
  return statSync(p).mode & 0o7777
}

describe("defend: usage", () => {
  it("returns 2 with usage for no subcommand, an unknown one and a bad flag", () => {
    const root = estate()
    expect(run(root, []).code).toBe(2)
    expect(run(root, ["nope"]).code).toBe(2)
    expect(run(root, ["run", "--force"]).code).toBe(2)
    expect(run(root, ["approve"]).code).toBe(2)
    expect(run(root, ["rotate", "session-key"]).code).toBe(2)
    expect(run(root, ["run", "--force"]).err).toContain("usage: nomark-secure defend")
  })
})

describe("defend run and status", () => {
  it("plans by default, exits 1 while something is open, and says nothing was changed", () => {
    const root = estate()
    const key = put(root, KEY, "k", 0o644)
    const r = run(root, ["run"])
    expect(r.code).toBe(1)
    expect(r.out).toContain("plan_only")
    expect(r.out).toContain("plan only: nothing in the estate was changed")
    expect(r.out).toContain("runs with --apply")
    expect(mode(key)).toBe(0o644)
  })

  it("ACCEPTANCE: 'defend run --apply' takes a 0644 key file to 0600, verifies it, and exits 0", () => {
    const root = estate()
    const key = put(root, KEY, "k", 0o644)
    const r = run(root, ["run", "--apply"])
    expect(mode(key)).toBe(0o600)
    expect(r.out).toContain("goals_met")
    expect(r.out).toContain("1 weakness(es) verified closed")
    expect(r.code).toBe(0)
    const status = run(root, ["status"])
    expect(status.code).toBe(0)
    expect(status.out).toContain("decision ledger verifies")
  })

  it("prints one JSON report with --json", () => {
    const root = estate()
    put(root, KEY, "k", 0o644)
    const parsed = JSON.parse(run(root, ["run", "--json"]).out) as { terminal: string; applied: boolean }
    expect(parsed).toMatchObject({ terminal: "plan_only", applied: false })
  })

  it("status before any run exits 1 and says the estate was never listed", () => {
    const r = run(estate(), ["status"])
    expect(r.code).toBe(1)
    expect(r.out).toContain("last listed never")
  })

  it("exits 1 when a check could not look, even with nothing found", () => {
    const root = mkdtempSync(join(tmpdir(), "nomark-defend-"))
    roots.push(root)
    const r = run(root, ["run", "--apply"])
    expect(r.code).toBe(1)
    expect(r.out).toContain("not assessed key-hygiene")
  })

  it("status after a run that could not look says so and exits 1, even with nothing found", () => {
    const root = mkdtempSync(join(tmpdir(), "nomark-defend-"))
    roots.push(root)
    put(root, KEY, "k", 0o600)
    chmodSync(join(root, ".nomark/private"), 0o700)
    expect(run(root, ["run", "--apply"]).code).toBe(1)
    const status = run(root, ["status"])
    expect(status.out).toContain("not assessed key-hygiene: git rules not evaluated: not a git work tree")
    expect(status.out).toContain("not assessed secret-exposure: tracked files not scanned: not a git work tree")
    expect(status.code).toBe(1)
    const json = JSON.parse(run(root, ["status", "--json"]).out) as { not_assessed: { check: string }[] }
    expect(json.not_assessed.map((n) => n.check).sort()).toEqual(["key-hygiene", "secret-exposure"])
  })

  it("a link planted at the state file gives one actionable line and exit 1", () => {
    const root = estate()
    run(root, ["run"])
    const elsewhere = join(mkdtempSync(join(tmpdir(), "nomark-defend-")), "state.json")
    roots.push(dirname(elsewhere))
    writeFileSync(elsewhere, readFileSync(statePath(root), "utf8"))
    rmSync(statePath(root))
    symlinkSync(elsewhere, statePath(root))
    const res = run(root, ["status"])
    expect(res.code).toBe(1)
    expect(res.err).toBe("defend: the state file is a symbolic link; the defender will not use it. If you did not put it there, treat the estate as tampered with")
  })

  it("strips terminal escapes that a tampered state file put into a summary", () => {
    const root = estate()
    put(root, KEY, "k", 0o644)
    run(root, ["run"])
    const state = readFileSync(statePath(root), "utf8").replace('"summary": "', '"summary": "\\u001b[31m')
    writeFileSync(statePath(root), state)
    const r = run(root, ["status"])
    expect(r.out).not.toContain("\u001b")
    expect(r.out).toContain("key-file-mode")
  })

  it("--json from run and status prints no raw DEL or C1 control that a tampered state file carried, and still parses to the same text", () => {
    const C1 = /[\u007f-\u009f]/
    const root = estate()
    put(root, KEY, "k", 0o644)
    run(root, ["run"])
    const planted = "\u009b2J\u009d0;PWNED\u009c\u007f"
    const tampered = readFileSync(statePath(root), "utf8").replace('"summary": "', `"summary": "${planted}`)
    expect(tampered).toContain(planted)
    writeFileSync(statePath(root), tampered)
    const status = run(root, ["status", "--json"])
    expect(status.out).not.toMatch(C1)
    const parsed = JSON.parse(status.out) as { weaknesses: { summary: string }[] }
    expect(parsed.weaknesses.some((w) => w.summary.startsWith(planted))).toBe(true)

    const kept = JSON.parse(tampered) as { weaknesses: Record<string, unknown>[] }
    const first = kept.weaknesses[0] ?? {}
    const rule = `vulnerable-dependency:${planted}`
    kept.weaknesses.push({ ...first, id: weaknessId("advisories", rule, []), check: "advisories", rule, asset_ids: [], remediation: null, state: "escalated" })
    writeFileSync(statePath(root), JSON.stringify(kept))
    const report = run(root, ["run", "--json"])
    expect(report.out).not.toMatch(C1)
    expect(report.out).toContain("PWNED")
    expect(JSON.stringify(JSON.parse(report.out) as unknown), "plain JSON.stringify of the same report would print them raw").toMatch(C1)
  })
})

describe("defend: what stops a command", () => {
  it("a held lock, a bad state file and a broken ledger each give one actionable line and exit 1", () => {
    const root = estate()
    put(root, KEY, "k", 0o644)
    run(root, ["run", "--apply"])

    const lock = join(defendDir(root), LOCK_FILENAME)
    const named = (text: string): number => text.split(".nomark/private/defend/state.lock").length - 1
    writeFileSync(lock, lockRecord(process.ppid))
    const locked = run(root, ["run"])
    expect(locked.code).toBe(1)
    expect(locked.err).toContain(`locked by pid ${process.ppid}`)
    expect(named(locked.err)).toBe(1)

    writeFileSync(lock, String(process.ppid))
    const elsewhere = run(root, ["run"])
    expect(elsewhere.code).toBe(1)
    expect(elsewhere.err).toContain("held by a process this one cannot see")
    expect(named(elsewhere.err)).toBe(1)

    writeFileSync(lock, lockRecord(2147483646))
    writeFileSync(`${lock}.steal`, lockRecord(process.ppid))
    const takingOver = run(root, ["run"])
    expect(takingOver.code).toBe(1)
    expect(takingOver.err).toMatch(/delete \.nomark\/private\/defend\/state\.lock\.steal$/)
    expect(named(takingOver.err)).toBe(1)
    rmSync(`${lock}.steal`)
    rmSync(lock)

    const ledger = readFileSync(ledgerPath(root), "utf8")
    writeFileSync(ledgerPath(root), ledger.replace('"outcome":"run"', '"outcome":"ask"'))
    const broken = run(root, ["run"])
    expect(broken.code).toBe(1)
    expect(broken.err).toContain("defend verify --recover")
    expect(run(root, ["verify"]).code).toBe(1)
    writeFileSync(ledgerPath(root), ledger)

    const state = readFileSync(statePath(root), "utf8")
    writeFileSync(statePath(root), "{")
    const bad = run(root, ["run"])
    expect(bad.code).toBe(1)
    expect(bad.err).toContain("state.json")
    expect(readFileSync(statePath(root), "utf8")).toBe("{")
    writeFileSync(statePath(root), state)
  })

  it("verify --recover sets a broken ledger aside for the owner and is refused to an agent or without a terminal", () => {
    const root = estate()
    put(root, KEY, "k", 0o644)
    run(root, ["run", "--apply"])
    const ledger = readFileSync(ledgerPath(root), "utf8")
    writeFileSync(ledgerPath(root), ledger.replace('"outcome":"run"', '"outcome":"ask"'))

    expect(run(root, ["verify", "--recover"], { env: { CLAUDECODE: "1" } }).code).toBe(1)
    expect(run(root, ["verify", "--recover"], { isTTY: false }).code).toBe(1)
    expect(readFileSync(ledgerPath(root), "utf8")).not.toBe(ledger)
    expect(run(root, ["verify"]).code).toBe(1)

    const recovered = run(root, ["verify", "--recover"])
    expect(recovered.code).toBe(0)
    expect(recovered.out).toContain("set aside")
    expect(run(root, ["verify"]).code).toBe(0)
    expect(readLedger(root).map((r) => r.type)).toEqual(["recovery"])
  })
})

describe("defend approve, deny and rotate are owner actions", () => {
  function memoryEstate(): string {
    const root = estate()
    put(root, "tasks/lessons.md", "lesson\n")
    attestMemory(root)
    const old = new Date(Date.now() - 200 * 86_400_000)
    utimesSync(memoryKeyPath(root), old, old)
    return root
  }

  function awaiting(root: string): string {
    const r = run(root, ["run", "--apply"])
    const id = /approve (int:[0-9a-f]+)/.exec(r.out)?.[1]
    expect(r.out).toContain("awaiting_approval")
    expect(id).toBeDefined()
    return id ?? ""
  }

  it("approve is refused to an agent and without a terminal, then works for the owner and the rotation runs once", () => {
    const root = memoryEstate()
    const before = readFileSync(memoryKeyPath(root), "utf8")
    const id = awaiting(root)

    const agent = run(root, ["approve", id], { env: { NOMARK_AGENT: "1" } })
    expect(agent.code).toBe(1)
    expect(agent.err).toContain("agent")
    expect(run(root, ["approve", id], { isTTY: false }).code).toBe(1)
    expect(readLedger(root).some((r) => r.type === "approval")).toBe(false)

    expect(run(root, ["approve", id]).code).toBe(0)
    const done = run(root, ["run", "--apply"])
    expect(done.code).toBe(0)
    expect(readFileSync(memoryKeyPath(root), "utf8")).not.toBe(before)
    expect(verifyMemory(root).ok).toBe(true)
    expect(run(root, ["approve", id]).code).toBe(1)
  })

  it("deny refuses the waiting intent, the key stays, and the next run asks again while the weakness remains", () => {
    const root = memoryEstate()
    const before = readFileSync(memoryKeyPath(root), "utf8")
    const id = awaiting(root)
    const denied = run(root, ["deny", id])
    expect(denied.code).toBe(0)
    expect(denied.out).toBe("defend deny: recorded; this intent is refused. A later run asks again while the weakness remains")
    const r = run(root, ["run", "--apply"])
    expect(r.out).not.toContain("denied by owner")
    expect(r.out).toContain(`pending ${id} rotate-memory-key: approve with 'nomark-secure defend approve ${id}'`)
    expect(readFileSync(memoryKeyPath(root), "utf8")).toBe(before)
    expect(run(root, ["approve", id]).code).toBe(0)
  })

  it("the usage text says a later run asks again after a deny", () => {
    expect(run(estate(), []).err).toContain(
      "deny <intent-id>        owner only: refuse one waiting intent; a later run asks again while the weakness remains",
    )
  })

  it("after the owner approves, run and status say it runs with --apply instead of asking for approval again", () => {
    const root = memoryEstate()
    const id = awaiting(root)
    expect(run(root, ["approve", id]).code).toBe(0)
    const expected = `pending ${id} rotate-memory-key: approved; runs with --apply`
    const planned = run(root, ["run"])
    const status = run(root, ["status"])
    expect(planned.out).toContain(expected)
    expect(status.out).toContain(expected)
    expect(planned.out).not.toContain("approve with")
    expect(status.out).not.toContain("approve with")
  })

  it("rotate memory-key is refused to an agent and without a terminal, and changes nothing", () => {
    const root = memoryEstate()
    const before = readFileSync(memoryKeyPath(root), "utf8")
    expect(run(root, ["rotate", "memory-key"], { env: { CLAUDECODE: "1" } }).code).toBe(1)
    expect(run(root, ["rotate", "memory-key"], { isTTY: false }).code).toBe(1)
    expect(readFileSync(memoryKeyPath(root), "utf8")).toBe(before)
    expect(existsSync(ledgerPath(root))).toBe(false)
  })

  it("rotate memory-key for the owner rotates, records it, and the next run sees no rollback", () => {
    const root = memoryEstate()
    const before = readFileSync(memoryKeyPath(root), "utf8")
    run(root, ["run", "--apply"])
    const r = run(root, ["rotate", "memory-key"])
    expect(r.code).toBe(0)
    expect(r.out).toContain("rotated (scheduled)")
    expect(readFileSync(memoryKeyPath(root), "utf8")).not.toBe(before)
    expect(verifyMemory(root).ok).toBe(true)
    const records = readLedger(root)
    expect(verifyLedger(records)).toBe(records.length)
    expect(records.at(-1)).toMatchObject({ type: "rotation", subject: "memory-key", data: { mode: "scheduled", ok: true } })
    const next = run(root, ["run", "--apply"])
    expect(next.out).not.toContain("memory-ledger-rollback")
    expect(next.code).toBe(0)
  })

  it("rotate memory-key --exposure leaves no ledger and tells the owner to re-attest", () => {
    const root = memoryEstate()
    const r = run(root, ["rotate", "memory-key", "--exposure"])
    expect(r.code).toBe(0)
    expect(r.out).toContain("memory attest")
    expect(existsSync(join(root, ".nomark/private/memory-integrity.jsonl"))).toBe(false)
  })
})

describe("defend monitor and triage only report", () => {
  const RECON = "python-requests/2.32 spa-api-recon"

  function log(root: string): string {
    return put(root, "access.log", `198.51.100.23 - - [02/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 512 "-" "${RECON}"\n`)
  }

  it("monitor reports a signal, exits 1, and records it in an estate without the source address", () => {
    const root = estate()
    const r = run(root, ["monitor", log(root)])
    expect(r.code).toBe(1)
    expect(r.out).toContain("ua-indicator")
    const records = readLedger(root)
    expect(records.map((x) => x.type)).toEqual(["signal"])
    expect(JSON.stringify(records)).not.toContain("198.51.100.23")
  })

  it("the ledger tags a source with the estate's own key, not a hash anyone can reverse by trying every address", () => {
    const root = estate()
    run(root, ["monitor", log(root)])
    run(root, ["monitor", log(root)])
    const data = readLedger(root).map((x) => x.data)
    const unkeyed = createHash("sha256").update("198.51.100.23").digest("hex")
    expect(data.map((d) => Object.keys(d).includes("source_hash"))).toEqual([false, false])
    expect(data[0]?.["source_tag"]).toMatch(/^[0-9a-f]{64}$/)
    expect(data[0]?.["source_tag"]).not.toBe(unkeyed)
    expect(data[1]?.["source_tag"]).toBe(data[0]?.["source_tag"])
    expect(mode(join(defendDir(root), "source-salt"))).toBe(0o600)
    expect(JSON.stringify(data)).not.toContain(readFileSync(join(defendDir(root), "source-salt"), "utf8").trim())
  })

  it("monitor outside an estate writes nothing", () => {
    const root = mkdtempSync(join(tmpdir(), "nomark-defend-"))
    roots.push(root)
    expect(run(root, ["monitor", log(root)]).code).toBe(1)
    expect(existsSync(join(root, ".nomark"))).toBe(false)
  })

  it("monitor still reports when the decision ledger is broken, and says the signal was not recorded", () => {
    const root = estate()
    put(root, ".nomark/private/defend/ledger.jsonl", "not json\n")
    const r = run(root, ["monitor", log(root)])
    expect(r.code).toBe(1)
    expect(r.out).toContain("ua-indicator")
    expect(r.err).toContain("not recorded")
  })

  it("triage passes its flags through and returns the triage exit code", () => {
    const root = estate()
    expect(run(root, ["triage", "--nope"]).code).toBe(2)
    expect([0, 1]).toContain(run(root, ["triage", "--json"]).code)
  })
})
