// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { execFileSync } from "node:child_process"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, statSync, symlinkSync, utimesSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { afterEach, describe, expect, it } from "vitest"
import { attestMemory, verifyMemory } from "../../memory/attest.js"
import { memoryKeyPath } from "../../memory/key.js"
import { memoryLedgerPath } from "../../memory/ledger.js"
import { runDefender } from "../engine.js"
import type { DefenderOptions } from "../engine.js"
import { recordOwnerVerdict } from "../gate.js"
import { DefendStateError, defendDir, loadState, lockRecord, saveState, statePath } from "../graph.js"
import { DefendLedgerError, ledgerPath, readLedger, verifyLedger } from "../ledger.js"
import { DEFEND_DIR, LOCK_FILENAME, PATCH_PLAN_FILENAME } from "../types.js"
import type { DefendState, RunReport, Weakness } from "../types.js"

const KEY = ".nomark/private/memory-integrity.key"
const DAY_MS = 86_400_000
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

function git(root: string, ...args: string[]): void {
  execFileSync("git", ["-c", "commit.gpgsign=false", ...args], { cwd: root, stdio: "ignore" })
}

/** A git estate whose private directory is ignored, so every check can look and nothing else is open. */
function estate(): string {
  const root = mkdtempSync(join(tmpdir(), "nomark-defend-"))
  roots.push(root)
  git(root, "init", "-q")
  git(root, "config", "user.email", "defend@test.invalid")
  git(root, "config", "user.name", "defend test")
  put(root, ".gitignore", ".nomark/private/\n")
  git(root, "add", "--", ".gitignore")
  git(root, "commit", "-q", "-m", "t")
  mkdirSync(join(root, ".nomark/private"), { recursive: true, mode: 0o700 })
  chmodSync(join(root, ".nomark/private"), 0o700)
  return root
}

function mode(p: string): number {
  return statSync(p).mode & 0o7777
}

function defend(root: string, over: Partial<DefenderOptions> = {}): RunReport {
  return runDefender({ root, apply: false, platform: "linux", env: {}, ...over })
}

function states(report: RunReport): readonly string[] {
  return report.weaknesses.map((w) => `${w.rule}:${w.state}`).sort()
}

function stateOf(report: RunReport, rule: string): string | undefined {
  return report.weaknesses.find((w) => w.rule === rule)?.state
}

function ledgerTypes(root: string): readonly string[] {
  return readLedger(root).map((r) => r.type)
}

describe("runDefender", () => {
  it("plan only: lists and assesses, changes nothing in the estate, and says what --apply would do", () => {
    const root = estate()
    const key = put(root, KEY, "k", 0o644)
    const report = defend(root)
    expect(report.terminal).toBe("plan_only")
    expect(report.applied).toBe(false)
    expect(report.changes).toBe(0)
    expect(mode(key)).toBe(0o644)
    expect(states(report)).toEqual(["key-file-mode:open"])
    expect(report.pending.map((i) => `${i.action}:${i.state}`)).toEqual(["fs-harden:open"])
    expect(ledgerTypes(root)).toEqual([])
  })

  it("ACCEPTANCE: a 0644 key file is 0600 after run --apply and its weakness is verified by a retest", () => {
    const root = estate()
    const key = put(root, KEY, "k", 0o644)
    chmodSync(join(root, ".nomark/private"), 0o755)
    const report = defend(root, { apply: true })
    expect(mode(key)).toBe(0o600)
    expect(mode(join(root, ".nomark/private"))).toBe(0o700)
    expect(states(report)).toEqual(["key-file-mode:verified", "private-dir-mode:verified"])
    expect(report.terminal).toBe("goals_met")
    expect(report.changes).toBe(2)
    expect(report.pending).toEqual([])
    expect(report.skipped).toEqual([])
    const records = readLedger(root)
    expect(verifyLedger(records)).toBe(records.length)
    expect(records.filter((r) => r.type === "gate-decision").map((r) => r.data["outcome"])).toEqual(["run", "run"])
    expect(records.filter((r) => r.type === "worker-result").map((r) => r.data["ok"])).toEqual([true, true])
    expect(records.filter((r) => r.type === "retest").map((r) => r.data["verdict"])).toEqual(["fixed", "fixed"])
  })

  it("a second --apply run finds nothing to do and changes nothing", () => {
    const root = estate()
    put(root, KEY, "k", 0o644)
    defend(root, { apply: true })
    const before = readLedger(root).length
    const again = defend(root, { apply: true })
    expect(again.terminal).toBe("goals_met")
    expect(again.changes).toBe(0)
    expect(readLedger(root).length).toBe(before)
  })

  it("the hardened key's weakness comes back as a regression when the mode is loosened again", () => {
    const root = estate()
    const key = put(root, KEY, "k", 0o644)
    defend(root, { apply: true })
    chmodSync(key, 0o644)
    const report = defend(root)
    const weakness = report.weaknesses.find((w) => w.rule === "key-file-mode") as Weakness
    expect(weakness.state).toBe("open")
    expect(weakness.regressions).toBe(1)
  })

  it("a weakness nothing can remediate is escalated to the owner and the run is quiescent, not met", () => {
    const root = estate()
    put(root, ".gitignore", "")
    put(root, KEY, "k", 0o600)
    const report = defend(root, { apply: true })
    expect(states(report)).toEqual(["key-not-ignored:escalated"])
    expect(report.terminal).toBe("quiescent")
    expect(report.changes).toBe(0)
  })

  it("says which checks could not look instead of counting them clean", () => {
    const root = mkdtempSync(join(tmpdir(), "nomark-defend-"))
    roots.push(root)
    put(root, KEY, "k", 0o600)
    chmodSync(join(root, ".nomark/private"), 0o700)
    const report = defend(root)
    expect(report.skipped.map((s) => s.check).sort()).toEqual(["key-hygiene", "secret-exposure"])
  })

  it("stops remediating at the change budget, still retests what it changed, and says so", () => {
    const root = estate()
    put(root, KEY, "k", 0o644)
    put(root, ".nomark/private/other.key", "k", 0o644)
    const report = defend(root, { apply: true, maxChanges: 1 })
    expect(report.terminal).toBe("budget_changes")
    expect(report.changes).toBe(1)
    expect(states(report)).toEqual(["key-file-mode:open", "key-file-mode:verified"])
  })

  it("stops at the round budget and says so", () => {
    const root = estate()
    put(root, KEY, "k", 0o644)
    const report = defend(root, { apply: true, maxRounds: 1 })
    expect(report.terminal).toBe("budget_rounds")
    expect(report.rounds).toBe(1)
    expect(report.weaknesses).toEqual([])
  })

  it("turns a supplied audit into escalated weaknesses and a patch plan, and leaves the manifests alone", () => {
    const root = estate()
    const manifest = put(root, "package.json", '{"name":"x"}\n')
    const audit = put(
      root,
      "audit.json",
      JSON.stringify({
        advisories: {
          "1": { id: 1, module_name: "semver", severity: "high", vulnerable_versions: "<7.5.2", patched_versions: ">=7.5.2", github_advisory_id: "GHSA-c2qf-rxjj-qqgw" },
        },
      }),
    )
    const report = defend(root, { apply: true, advisoriesPath: audit })
    expect(states(report)).toEqual(["vulnerable-dependency:GHSA-c2qf-rxjj-qqgw:escalated"])
    expect(report.terminal).toBe("quiescent")
    const plan = JSON.parse(readFileSync(join(root, DEFEND_DIR, PATCH_PLAN_FILENAME), "utf8")) as { entries: { override: unknown }[] }
    expect(plan.entries[0]?.override).toEqual({ selector: "semver@<7.5.2", to: ">=7.5.2" })
    expect(readFileSync(manifest, "utf8")).toBe('{"name":"x"}\n')
  })
})

describe("runDefender: key rotation waits for the owner", () => {
  function memoryEstate(): string {
    const root = estate()
    put(root, "tasks/lessons.md", "lesson\n")
    put(root, ".nomark/memory/a.md", "memory\n")
    attestMemory(root)
    const old = new Date(Date.now() - 200 * DAY_MS)
    utimesSync(memoryKeyPath(root), old, old)
    return root
  }

  it("asks, is not run by --apply alone, runs once approved, and the approval is used up", () => {
    const root = memoryEstate()
    const keyBefore = readFileSync(memoryKeyPath(root), "utf8")

    const first = defend(root, { apply: true })
    expect(first.terminal).toBe("awaiting_approval")
    expect(stateOf(first, "key-age")).toBe("open")
    expect(readFileSync(memoryKeyPath(root), "utf8")).toBe(keyBefore)
    const intent = first.pending[0]
    expect(intent?.state).toBe("awaiting_approval")

    const still = defend(root, { apply: true })
    expect(still.terminal).toBe("awaiting_approval")
    expect(readFileSync(memoryKeyPath(root), "utf8")).toBe(keyBefore)

    expect(recordOwnerVerdict(root, intent?.id ?? "", "approve", { env: {}, isTTY: true, now: new Date() })).toEqual({ ok: true, reason: "approved" })

    const planned = defend(root)
    expect(planned.terminal).toBe("plan_only")
    expect(readFileSync(memoryKeyPath(root), "utf8")).toBe(keyBefore)

    const done = defend(root, { apply: true })
    expect(readFileSync(memoryKeyPath(root), "utf8")).not.toBe(keyBefore)
    expect(verifyMemory(root).ok).toBe(true)
    expect(stateOf(done, "key-age")).toBe("verified")
    expect(done.terminal).toBe("goals_met")
    expect(ledgerTypes(root).filter((t) => t === "approval" || t === "approval-consumed" || t === "rotation")).toEqual([
      "approval",
      "approval-consumed",
      "rotation",
    ])

    const after = defend(root, { apply: true })
    expect(after.terminal).toBe("goals_met")
    expect(after.changes).toBe(0)
  })

  it("an agent caller cannot approve, and nothing is rotated", () => {
    const root = memoryEstate()
    const keyBefore = readFileSync(memoryKeyPath(root), "utf8")
    const first = defend(root, { apply: true })
    const id = first.pending[0]?.id ?? ""
    expect(recordOwnerVerdict(root, id, "approve", { env: { CLAUDECODE: "1" }, isTTY: true, now: new Date() }).ok).toBe(false)
    expect(defend(root, { apply: true }).terminal).toBe("awaiting_approval")
    expect(readFileSync(memoryKeyPath(root), "utf8")).toBe(keyBefore)
  })

  it("a deny refuses the one waiting intent: the key stays, and the next run asks the owner again while the weakness remains", () => {
    const root = memoryEstate()
    const keyBefore = readFileSync(memoryKeyPath(root), "utf8")
    const id = defend(root, { apply: true }).pending[0]?.id ?? ""
    expect(recordOwnerVerdict(root, id, "deny", { env: {}, isTTY: true, now: new Date() }).ok).toBe(true)
    expect(loadState(root).intents.find((i) => i.id === id)?.state).toBe("refused")
    const report = defend(root, { apply: true })
    expect(readFileSync(memoryKeyPath(root), "utf8")).toBe(keyBefore)
    expect(ledgerTypes(root)).not.toContain("rotation")
    expect(stateOf(report, "key-age")).toBe("open")
    expect(report.weaknesses.find((w) => w.rule === "key-age")?.escalation ?? null).not.toBe("gate refused: denied by owner")
    expect(report.terminal).toBe("awaiting_approval")
    expect(report.pending.map((i) => `${i.id}:${i.state}`)).toEqual([`${id}:awaiting_approval`])
  })

  it("an owner who denied can change their mind: a later approve is recorded and the rotation runs once", () => {
    const root = memoryEstate()
    const keyBefore = readFileSync(memoryKeyPath(root), "utf8")
    const tty = { env: {}, isTTY: true, now: new Date() }
    const id = defend(root, { apply: true }).pending[0]?.id ?? ""
    expect(recordOwnerVerdict(root, id, "deny", tty).ok).toBe(true)
    defend(root, { apply: true })
    expect(recordOwnerVerdict(root, id, "approve", tty)).toEqual({ ok: true, reason: "approved" })
    const done = defend(root, { apply: true })
    expect(readFileSync(memoryKeyPath(root), "utf8")).not.toBe(keyBefore)
    expect(stateOf(done, "key-age")).toBe("verified")
    expect(ledgerTypes(root).filter((t) => t === "rotation")).toHaveLength(1)
  })

  it("a deny given in one key-age episode does not refuse a later, separate episode", () => {
    const root = memoryEstate()
    const tty = { env: {}, isTTY: true, now: new Date() }
    const id = defend(root, { apply: true }).pending.find((i) => i.action === "rotate-memory-key")?.id ?? ""
    expect(recordOwnerVerdict(root, id, "deny", tty).ok).toBe(true)
    const fresh = new Date()
    utimesSync(memoryKeyPath(root), fresh, fresh)
    expect(defend(root, { apply: true }).terminal).toBe("goals_met")
    const old = new Date(Date.now() - 200 * DAY_MS)
    utimesSync(memoryKeyPath(root), old, old)
    const later = defend(root, { apply: true })
    expect(later.weaknesses.find((w) => w.rule === "key-age")?.escalation ?? null).not.toBe("gate refused: denied by owner")
    expect(later.pending.map((i) => `${i.id}:${i.state}`)).toContain(`${id}:awaiting_approval`)
    expect(recordOwnerVerdict(root, id, "approve", tty)).toEqual({ ok: true, reason: "approved" })
  })

  it("never plans or runs a scheduled rotation for a key the same run reports as tracked by git", () => {
    const root = mkdtempSync(join(tmpdir(), "nomark-defend-"))
    roots.push(root)
    git(root, "init", "-q")
    git(root, "config", "user.email", "defend@test.invalid")
    git(root, "config", "user.name", "defend test")
    put(root, "tasks/lessons.md", "lesson\n")
    attestMemory(root)
    chmodSync(join(root, ".nomark/private"), 0o700)
    chmodSync(memoryKeyPath(root), 0o600)
    chmodSync(memoryLedgerPath(root), 0o600)
    git(root, "add", "-A")
    const old = new Date(Date.now() - 200 * DAY_MS)
    utimesSync(memoryKeyPath(root), old, old)
    const keyBefore = readFileSync(memoryKeyPath(root), "utf8")

    const first = defend(root, { apply: true })
    expect(stateOf(first, "key-tracked-by-git")).toBe("escalated")
    const keyAge = first.weaknesses.find((w) => w.rule === "key-age")
    expect(keyAge?.state).toBe("escalated")
    expect(keyAge?.escalation).toBe(
      "the key is reported as tracked by git; remove it from git, then run 'nomark-secure defend rotate memory-key --exposure'",
    )
    expect(first.pending.filter((i) => i.action === "rotate-memory-key")).toEqual([])
    defend(root, { apply: true })
    expect(readFileSync(memoryKeyPath(root), "utf8")).toBe(keyBefore)
    expect(ledgerTypes(root)).not.toContain("rotation")
    expect(existsSync(join(root, ".nomark/private/retired"))).toBe(false)
  })

  it("withdraws a waiting rotation, and ends its approval, once the key is reported tracked by git", () => {
    const root = memoryEstate()
    const keyBefore = readFileSync(memoryKeyPath(root), "utf8")
    const id = defend(root, { apply: true }).pending[0]?.id ?? ""
    expect(recordOwnerVerdict(root, id, "approve", { env: {}, isTTY: true, now: new Date() }).ok).toBe(true)
    git(root, "add", "-f", "--", KEY)
    const report = defend(root, { apply: true })
    expect(readFileSync(memoryKeyPath(root), "utf8")).toBe(keyBefore)
    expect(ledgerTypes(root)).not.toContain("rotation")
    expect(report.pending).toEqual([])
    expect(ledgerTypes(root).filter((t) => t === "approval" || t === "approval-consumed")).toEqual(["approval", "approval-consumed"])
    const decisions = readLedger(root).filter((r) => r.type === "gate-decision" && r.subject === id).map((r) => r.data["outcome"])
    expect(decisions).toEqual(["ask", "refuse"])
  })

  it("does not plan a rotation while the memory ledger fails verification", () => {
    const root = memoryEstate()
    const ledger = memoryLedgerPath(root)
    writeFileSync(ledger, readFileSync(ledger, "utf8").replace(/"content_hash":"[0-9a-f]{4}/, '"content_hash":"0000'))
    const report = defend(root, { apply: true })
    const keyAge = report.weaknesses.find((w) => w.rule === "key-age")
    expect(keyAge?.state).toBe("escalated")
    expect(keyAge?.escalation).toBe("memory ledger integrity must be resolved before the key is rotated")
    expect(report.weaknesses.some((w) => w.rule === "memory-ledger-chain" && w.state === "escalated")).toBe(true)
    expect(report.pending).toEqual([])
    expect(report.terminal).toBe("quiescent")
  })

  it("flags the memory ledger disappearing after a clean run as a rollback", () => {
    const root = memoryEstate()
    utimesSync(memoryKeyPath(root), new Date(), new Date())
    expect(defend(root, { apply: true }).terminal).toBe("goals_met")
    rmSync(memoryLedgerPath(root))
    expect(stateOf(defend(root), "memory-ledger-rollback")).toBe("escalated")
  })

  it("an approval does not outlive a gate refusal: after the key path was tampered with, the owner is asked again", () => {
    const root = memoryEstate()
    const key = memoryKeyPath(root)
    const keyBefore = readFileSync(key, "utf8")
    const id = defend(root, { apply: true }).pending[0]?.id ?? ""
    expect(recordOwnerVerdict(root, id, "approve", { env: {}, isTTY: true, now: new Date() }).ok).toBe(true)

    renameSync(key, `${key}.real`)
    symlinkSync(`${key}.real`, key)
    defend(root, { apply: true })
    const decisions = readLedger(root).filter((r) => r.type === "gate-decision" && r.subject === id).map((r) => r.data["outcome"])
    expect(decisions).toEqual(["ask", "refuse"])

    rmSync(key)
    renameSync(`${key}.real`, key)
    const third = defend(root, { apply: true })
    expect(readFileSync(key, "utf8")).toBe(keyBefore)
    expect(ledgerTypes(root)).not.toContain("rotation")
    expect(third.terminal).toBe("awaiting_approval")
  })

  it("an approval ends when its intent is withdrawn, even if its target has left the inventory", () => {
    const root = memoryEstate()
    const key = memoryKeyPath(root)
    const keyBefore = readFileSync(key, "utf8")
    const id = defend(root, { apply: true }).pending[0]?.id ?? ""
    expect(recordOwnerVerdict(root, id, "approve", { env: {}, isTTY: true, now: new Date() }).ok).toBe(true)

    renameSync(key, `${key}.away`)
    defend(root, { apply: true })
    expect(ledgerTypes(root).filter((t) => t === "approval" || t === "approval-consumed")).toEqual(["approval", "approval-consumed"])

    renameSync(`${key}.away`, key)
    const third = defend(root, { apply: true })
    expect(readFileSync(key, "utf8")).toBe(keyBefore)
    expect(ledgerTypes(root)).not.toContain("rotation")
    expect(third.terminal).toBe("awaiting_approval")
  })

  it("records a withdrawn rotation intent in the decision ledger", () => {
    const root = memoryEstate()
    const id = defend(root, { apply: true }).pending[0]?.id ?? ""
    utimesSync(memoryKeyPath(root), new Date(), new Date())
    const report = defend(root, { apply: true })
    expect(report.pending).toEqual([])
    const decisions = readLedger(root).filter((r) => r.type === "gate-decision" && r.subject === id).map((r) => r.data["outcome"])
    expect(decisions).toEqual(["ask", "refuse"])
  })
})

describe("runDefender: what stops a run before it starts", () => {
  it("refuses to run on a decision ledger that does not verify", () => {
    const root = estate()
    put(root, KEY, "k", 0o644)
    defend(root, { apply: true })
    const path = ledgerPath(root)
    writeFileSync(path, readFileSync(path, "utf8").replace('"outcome":"run"', '"outcome":"ask"'))
    expect(() => defend(root, { apply: true })).toThrow(DefendLedgerError)
  })

  it("refuses to run while a live process holds the lock", () => {
    const root = estate()
    mkdirSync(defendDir(root), { recursive: true })
    writeFileSync(join(defendDir(root), LOCK_FILENAME), lockRecord(process.ppid))
    expect(() => defend(root)).toThrow(`locked by pid ${process.ppid}`)
  })

  it("refuses a state file that fails validation and does not reset it", () => {
    const root = estate()
    defend(root)
    writeFileSync(statePath(root), '{"version":1}')
    expect(() => defend(root)).toThrow(DefendStateError)
    expect(readFileSync(statePath(root), "utf8")).toBe('{"version":1}')
  })

  it("a planted state cannot make the defender change a file outside the estate", () => {
    const root = estate()
    const outside = put(mkdtempSync(join(tmpdir(), "nomark-defend-")), "victim", "v", 0o644)
    roots.push(dirname(outside))
    const planted: DefendState = {
      ...loadState(root),
      weaknesses: [
        {
          id: "weak:planted",
          check: "advisories",
          rule: "planted",
          severity: "critical",
          asset_ids: [`path:../${dirname(outside).split("/").pop() ?? ""}/victim`],
          summary: "planted",
          remediation: "fs-harden",
          escalation: null,
          state: "open",
          attempts: 0,
          regressions: 0,
          first_seen: "2026-12-01T00:00:00.000Z",
          last_seen: "2026-12-01T00:00:00.000Z",
        },
      ],
    }
    saveState(root, planted)
    const report = defend(root, { apply: true })
    expect(mode(outside)).toBe(0o644)
    expect(report.changes).toBe(0)
    expect(report.weaknesses[0]?.state).toBe("escalated")
    expect(report.weaknesses[0]?.escalation).toBe("no check reported this weakness in this run, so nothing is done on the stored record alone")
    expect(ledgerTypes(root)).toEqual([])
    expect(existsSync(outside)).toBe(true)
  })
})

function awsShaped(): string {
  return ["AK", "IA", "QZ7X", "K2M9", "P4L8", "W3RT"].join("")
}

describe("runDefender: the state file alone changes nothing", () => {
  it("a weakness that is only in the cached state, not found by this run, is not remediated", () => {
    const root = estate()
    const manifest = put(root, "package.json", "{}\n", 0o644)
    defend(root)
    const planted: DefendState = {
      ...loadState(root),
      weaknesses: [
        {
          id: "weak:planted",
          check: "advisories",
          rule: "planted",
          severity: "critical",
          asset_ids: ["path:package.json"],
          summary: "planted",
          remediation: "fs-harden",
          escalation: null,
          state: "open",
          attempts: 0,
          regressions: 0,
          first_seen: "2026-12-01T00:00:00.000Z",
          last_seen: "9999-12-31T00:00:00.000Z",
        },
      ],
    }
    saveState(root, planted)
    const report = defend(root, { apply: true })
    expect(mode(manifest)).toBe(0o644)
    expect(report.changes).toBe(0)
    expect(ledgerTypes(root)).toEqual([])
    expect(report.terminal).not.toBe("goals_met")
  })
})

describe("runDefender: a check that could not look everywhere closes nothing", () => {
  it("keeps a tracked-secret escalation when the next run cannot scan tracked files", () => {
    const root = estate()
    put(root, "config/app.txt", `id ${awsShaped()}\n`)
    git(root, "add", "--", "config/app.txt")
    git(root, "commit", "-q", "-m", "t2")
    expect(stateOf(defend(root), "secret-in-tracked-file")).toBe("escalated")

    renameSync(join(root, ".git"), join(root, "git.away"))
    const second = defend(root)
    expect(second.skipped.map((s) => s.check)).toContain("secret-exposure")
    expect(stateOf(second, "secret-in-tracked-file")).toBe("escalated")
    expect(second.terminal).toBe("quiescent")
  })

  it("outside a git work tree a tightened key still closes on its retest: only the git rules stay unjudged", () => {
    const root = mkdtempSync(join(tmpdir(), "nomark-defend-"))
    roots.push(root)
    const key = put(root, KEY, "k", 0o644)
    chmodSync(join(root, ".nomark/private"), 0o700)
    const report = defend(root, { apply: true })
    expect(mode(key)).toBe(0o600)
    expect(stateOf(report, "key-file-mode")).toBe("verified")
    expect(report.terminal).toBe("quiescent")
    expect(loadState(root).not_assessed.map((n) => n.check).sort()).toEqual(["key-hygiene", "secret-exposure"])
  })

  it("is quiescent, not goals_met, when nothing is open but a check could not look", () => {
    const root = mkdtempSync(join(tmpdir(), "nomark-defend-"))
    roots.push(root)
    put(root, KEY, "k", 0o600)
    chmodSync(join(root, ".nomark/private"), 0o700)
    const report = defend(root, { apply: true })
    expect(report.weaknesses.filter((w) => w.state !== "verified")).toEqual([])
    expect(report.skipped.length).toBeGreaterThan(0)
    expect(report.terminal).toBe("quiescent")
  })
})
