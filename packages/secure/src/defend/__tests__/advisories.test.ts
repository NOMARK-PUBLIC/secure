// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { execFileSync } from "node:child_process"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, truncateSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { afterEach, describe, expect, it } from "vitest"
import { MAX_ADVISORIES, MAX_AUDIT_BYTES, checkAdvisories, parseAudit, readAudit } from "../checks/advisories.js"
import { runDefender } from "../engine.js"
import { DefendFileError } from "../files.js"
import { buildPatchPlan, removePatchPlan, writePatchPlan } from "../remediate/patch-plan.js"
import { DEFEND_DIR, PATCH_PLAN_FILENAME } from "../types.js"
import type { Asset, CheckContext, DefendState } from "../types.js"

const NOW = new Date("2026-12-01T00:00:00.000Z")
const HOSTILE = ["\n", "\r", "\x1b", ";", "$", "`", "&", "(", ")", "'", "\""]
const roots: string[] = []

afterEach(() => {
  for (const r of roots.splice(0)) rmSync(r, { recursive: true, force: true })
})

function root(): string {
  const dir = mkdtempSync(join(tmpdir(), "nomark-defend-"))
  roots.push(dir)
  return dir
}

function advisory(over: Record<string, unknown>): Record<string, unknown> {
  return {
    id: 1,
    module_name: "pkg",
    severity: "high",
    title: "t",
    vulnerable_versions: "<1.0.0",
    patched_versions: ">=1.0.0",
    findings: [{ version: "0.9.0", paths: ["."] }],
    ...over
  }
}

function audit(...entries: Record<string, unknown>[]): string {
  const advisories: Record<string, unknown> = {}
  for (const e of entries) advisories[String(e["id"])] = e
  return JSON.stringify({ advisories, metadata: { vulnerabilities: {} } })
}

const REALISTIC = audit(
  advisory({
    id: 1097682,
    module_name: "semver",
    severity: "moderate",
    vulnerable_versions: ">=7.0.0 <7.5.2",
    patched_versions: ">=7.5.2",
    github_advisory_id: "GHSA-c2qf-rxjj-qqgw",
    cves: ["CVE-2022-25883"]
  }),
  advisory({
    id: 1096410,
    module_name: "braces",
    severity: "critical",
    vulnerable_versions: "<3.0.3",
    patched_versions: ">=3.0.3",
    github_advisory_id: "GHSA-grv7-fg5c-xmjg"
  })
)

function state(assets: readonly Asset[] = []): DefendState {
  return { version: 1, assets, weaknesses: [], intents: [], inventory_ts: null, memory_ledger_anchor: null, not_assessed: [] }
}

function manifest(key: string): Asset {
  return { kind: "manifest", key, attrs: {}, id: `manifest:${key}`, first_seen: NOW.toISOString(), last_seen: NOW.toISOString() }
}

function ctx(r: string, advisoriesPath: string | null, assets: readonly Asset[] = []): CheckContext {
  return { root: r, state: state(assets), now: NOW, maxKeyAgeDays: 90, advisoriesPath }
}

function auditFile(r: string, text: string): string {
  const p = join(r, "audit.json")
  writeFileSync(p, text)
  return p
}

describe("parseAudit", () => {
  it("parses a realistic audit, sorts by id and maps severities", () => {
    const parsed = parseAudit(REALISTIC)
    expect(parsed).toEqual([
      { id: "GHSA-c2qf-rxjj-qqgw", module: "semver", severity: "medium", vulnerable: ">=7.0.0 <7.5.2", patched: ">=7.5.2", exact: true },
      { id: "GHSA-grv7-fg5c-xmjg", module: "braces", severity: "critical", vulnerable: "<3.0.3", patched: ">=3.0.3", exact: true }
    ])
  })

  it("maps every pnpm severity and falls back to medium", () => {
    const sev = (s: unknown): string | undefined => parseAudit(audit(advisory({ severity: s })))?.[0]?.severity
    expect([sev("critical"), sev("high"), sev("moderate"), sev("low"), sev("info"), sev("bogus"), sev(7)]).toEqual([
      "critical",
      "high",
      "medium",
      "low",
      "low",
      "medium",
      "medium"
    ])
  })

  it("uses the numeric id when there is no GHSA id", () => {
    expect(parseAudit(audit(advisory({ id: 42 })))?.[0]?.id).toBe("42")
  })

  it("gives patched null for <0.0.0, empty or missing patched_versions", () => {
    const patched = (p: unknown): string | null | undefined => parseAudit(audit(advisory({ patched_versions: p })))?.[0]?.patched
    expect([patched("<0.0.0"), patched(""), patched(undefined)]).toEqual([null, null, null])
  })

  it("drops entries missing module_name or vulnerable_versions, or with an empty id or module after cleaning", () => {
    const parsed = parseAudit(
      audit(
        advisory({ id: 1, module_name: undefined }),
        advisory({ id: 2, vulnerable_versions: undefined }),
        advisory({ id: 3, module_name: "\n;$" }),
        advisory({ id: 4, github_advisory_id: "();" }),
        advisory({ id: 5 })
      )
    )
    expect(parsed?.map((a) => a.id)).toEqual(["5"])
  })

  it("returns null for not-JSON, a JSON array, or no advisories object", () => {
    expect(parseAudit("not json {")).toBeNull()
    expect(parseAudit("[]")).toBeNull()
    expect(parseAudit("{}")).toBeNull()
    expect(parseAudit(JSON.stringify({ advisories: [] }))).toBeNull()
  })

  it("truncates cleaned strings to 120 characters", () => {
    expect(parseAudit(audit(advisory({ module_name: "a".repeat(500) })))?.[0]?.module).toBe("a".repeat(120))
  })
})

describe("checkAdvisories", () => {
  it("gives ran false when no audit file is supplied", () => {
    const out = checkAdvisories(ctx(root(), null))
    expect(out).toEqual({ check: "advisories", ran: false, findings: [], skipped: "no audit file supplied" })
  })

  it("gives ran false with a reason for a missing file, not-JSON, a JSON array and an oversize file", () => {
    const r = root()
    const missing = checkAdvisories(ctx(r, join(r, "absent.json")))
    const notJson = checkAdvisories(ctx(r, auditFile(r, "<html>nope")))
    const array = checkAdvisories(ctx(r, auditFile(r, "[1,2]")))
    const big = join(r, "big.json")
    writeFileSync(big, "")
    truncateSync(big, MAX_AUDIT_BYTES + 1)
    const oversize = checkAdvisories(ctx(r, big))
    for (const out of [missing, notJson, array, oversize]) {
      expect(out.ran).toBe(false)
      expect(out.findings).toEqual([])
      expect(out.skipped).toMatch(/\S/)
    }
    expect(missing.skipped).toMatch(/not found/)
    expect(notJson.skipped).toMatch(/not pnpm audit JSON/)
    expect(array.skipped).toMatch(/not pnpm audit JSON/)
    expect(oversize.skipped).toMatch(/exceeds/)
  })

  it("reports one finding per advisory with distinct rules, anchored to the lockfile when inventoried", () => {
    const r = root()
    const path = auditFile(r, REALISTIC)
    const out = checkAdvisories(ctx(r, path, [manifest("package.json"), manifest("pnpm-lock.yaml")]))
    expect(out.ran).toBe(true)
    expect(out.skipped).toBeNull()
    expect(out.findings).toEqual([
      {
        check: "advisories",
        rule: "vulnerable-dependency:GHSA-c2qf-rxjj-qqgw",
        severity: "medium",
        asset_keys: ["pnpm-lock.yaml"],
        summary: "semver >=7.0.0 <7.5.2 (GHSA-c2qf-rxjj-qqgw)",
        remediation: null,
        escalation: "override semver to >=7.5.2; see the patch plan"
      },
      {
        check: "advisories",
        rule: "vulnerable-dependency:GHSA-grv7-fg5c-xmjg",
        severity: "critical",
        asset_keys: ["pnpm-lock.yaml"],
        summary: "braces <3.0.3 (GHSA-grv7-fg5c-xmjg)",
        remediation: null,
        escalation: "override braces to >=3.0.3; see the patch plan"
      }
    ])
    expect(new Set(out.findings.map((f) => f.rule)).size).toBe(out.findings.length)
  })

  it("anchors to package.json when the inventory has no lockfile", () => {
    const r = root()
    const out = checkAdvisories(ctx(r, auditFile(r, REALISTIC), [manifest("package.json")]))
    expect(out.findings.map((f) => f.asset_keys)).toEqual([["package.json"], ["package.json"]])
  })

  it("escalates removal when no patched version is published", () => {
    const r = root()
    const out = checkAdvisories(ctx(r, auditFile(r, audit(advisory({ id: 9, module_name: "left-pad", patched_versions: "<0.0.0" })))))
    expect(out.findings[0]?.escalation).toBe("no patched version is published; consider removing or replacing left-pad")
  })

  it("is ran true with no findings for an audit with no advisories", () => {
    const r = root()
    expect(checkAdvisories(ctx(r, auditFile(r, audit())))).toEqual({ check: "advisories", ran: true, findings: [], skipped: null })
  })
})

describe("hostile strings", () => {
  it("are cleaned out of the finding and the plan", () => {
    const r = root()
    const text = audit(
      advisory({
        id: 7,
        module_name: "evil\n\x1b[31mpkg;rm -rf $HOME`id`&&(curl x)'\"",
        github_advisory_id: "GHSA-1\n\x1b[0m;$(reboot)",
        vulnerable_versions: "<2.0.0\n;`x`",
        patched_versions: ">=2.0.0$(y)"
      })
    )
    const out = checkAdvisories(ctx(r, auditFile(r, text)))
    const parsed = parseAudit(text) ?? []
    const plan = buildPatchPlan(parsed, NOW)
    const surfaces = [
      ...out.findings.map((f) => `${f.rule}|${f.summary.replace(/ \((.*)\)$/, " $1")}|${(f.escalation ?? "").replace("; see the patch plan", "")}`),
      ...plan.entries.map((e) => `${e.advisory}|${e.module}|${e.vulnerable}|${e.patched ?? ""}|${e.override?.selector ?? ""}|${e.override?.to ?? ""}`)
    ]
    expect(out.findings).toHaveLength(1)
    expect(plan.entries).toHaveLength(1)
    for (const s of surfaces) for (const c of HOSTILE) expect(s).not.toContain(c)
    const serialized = JSON.stringify(plan)
    expect(serialized).not.toContain("\\n")
    expect(serialized).not.toContain("\\u001b")
    expect(out.findings[0]?.summary).toBe("evil31mpkgrm -rf HOMEidcurl x <2.0.0x (GHSA-10mreboot)")
    expect(out.findings[0]?.escalation).toBe(
      "the module name or version range of advisory GHSA-10mreboot could not be carried exactly, so no override is proposed: read the advisory and choose one by hand"
    )
    expect(plan.entries[0]?.override).toBeNull()
  })

  it("a version range too long to carry whole never becomes an override that selects other versions", () => {
    const range = "<1.10.15 || >=2.0.0 <2.10.19 || >=3.0.0 <3.10.12 || >=4.0.0 <4.10.15 || >=5.0.0 <5.10.18 || >=6.0.0 <6.10.20 || >=7.0.0 <7.0.3"
    expect(range.length).toBeGreaterThan(120)
    const parsed = parseAudit(audit(advisory({ vulnerable_versions: range, patched_versions: ">=7.0.3" }))) ?? []
    expect(parsed[0]?.exact).toBe(false)
    const entry = buildPatchPlan(parsed, NOW).entries[0]
    expect(entry?.override).toBeNull()
    expect(entry?.patched).toBe(">=7.0.3")
  })
})

describe("the audit file is read once and never past its limit", () => {
  it("uses the audit it is handed and does not open the path again", () => {
    const r = root()
    const handed = readAudit(auditFile(r, audit(advisory({ module_name: "first" }))))
    writeFileSync(join(r, "audit.json"), audit(advisory({ module_name: "second" })))
    const out = checkAdvisories(ctx(r, join(r, "audit.json")), handed)
    expect(out.findings.map((f) => f.summary)).toEqual(["first <1.0.0 (1)"])
  })

  it("a FIFO where the audit file should be is refused without waiting on it", () => {
    const r = root()
    execFileSync("mkfifo", [join(r, "audit.json")])
    expect(readAudit(join(r, "audit.json"))).toEqual({ advisories: null, reason: "audit file is not a regular file" })
    expect(checkAdvisories(ctx(r, join(r, "audit.json"))).ran).toBe(false)
  })

  it("more advisories than the limit leaves the advisory rules unjudged", () => {
    const r = root()
    const many = Array.from({ length: MAX_ADVISORIES + 1 }, (_, i) => advisory({ id: i + 1 }))
    const out = checkAdvisories(ctx(r, auditFile(r, audit(...many))))
    expect(out.findings).toHaveLength(MAX_ADVISORIES)
    expect(out.unjudged).toEqual(["vulnerable-dependency"])
  })
})

describe("patch plan", () => {
  it("builds overrides, and a null override when there is no fix", () => {
    const parsed = parseAudit(
      audit(advisory({ id: 1, module_name: "semver", vulnerable_versions: "<7.5.2", patched_versions: ">=7.5.2" }), advisory({ id: 2, module_name: "left-pad", patched_versions: "<0.0.0" }))
    ) ?? []
    const plan = buildPatchPlan(parsed, NOW)
    expect(plan.version).toBe(1)
    expect(plan.generated).toBe("2026-12-01T00:00:00.000Z")
    expect(plan.entries).toEqual([
      { advisory: "1", module: "semver", severity: "high", vulnerable: "<7.5.2", patched: ">=7.5.2", override: { selector: "semver@<7.5.2", to: ">=7.5.2" } },
      { advisory: "2", module: "left-pad", severity: "high", vulnerable: "<1.0.0", patched: null, override: null }
    ])
    expect(plan.note).toMatch(/proposal/)
    expect(plan.note).toMatch(/nothing was changed/i)
    expect(plan.note).toMatch(/pnpm overrides/)
  })

  it("writes the plan at the defender path with mode 0600 and leaves package.json byte-identical", () => {
    const r = root()
    const pkg = join(r, "package.json")
    writeFileSync(pkg, '{\n  "name": "estate",\n  "dependencies": { "semver": "7.0.0" }\n}\n')
    const before = readFileSync(pkg)
    const plan = buildPatchPlan(parseAudit(REALISTIC) ?? [], NOW)
    const rel = writePatchPlan(r, plan)
    expect(rel).toBe(`${DEFEND_DIR}/${PATCH_PLAN_FILENAME}`)
    const abs = join(r, ...rel.split("/"))
    expect(statSync(abs).mode & 0o777).toBe(0o600)
    expect(statSync(join(r, ...DEFEND_DIR.split("/"))).mode & 0o777).toBe(0o700)
    expect(JSON.parse(readFileSync(abs, "utf8"))).toEqual(plan)
    expect(readFileSync(pkg).equals(before)).toBe(true)
  })

  it("removePatchPlan removes the plan, and says so; with no plan it removes nothing", () => {
    const r = root()
    const abs = join(r, ...writePatchPlan(r, buildPatchPlan(parseAudit(REALISTIC) ?? [], NOW)).split("/"))
    expect(removePatchPlan(r)).toBe(true)
    expect(existsSync(abs)).toBe(false)
    expect(removePatchPlan(r)).toBe(false)
    expect(removePatchPlan(root())).toBe(false)
  })

  it("removePatchPlan removes a link planted at the plan without following it, and refuses a linked defender directory", () => {
    const r = root()
    const outside = join(root(), "victim.json")
    writeFileSync(outside, "keep")
    mkdirSync(join(r, ...DEFEND_DIR.split("/")), { recursive: true })
    symlinkSync(outside, join(r, DEFEND_DIR, PATCH_PLAN_FILENAME))
    expect(removePatchPlan(r)).toBe(true)
    expect(readFileSync(outside, "utf8")).toBe("keep")

    const r2 = root()
    const elsewhere = root()
    writeFileSync(join(elsewhere, PATCH_PLAN_FILENAME), "keep")
    mkdirSync(join(r2, ".nomark/private"), { recursive: true })
    symlinkSync(elsewhere, join(r2, DEFEND_DIR))
    expect(() => removePatchPlan(r2)).toThrow(DefendFileError)
    expect(readFileSync(join(elsewhere, PATCH_PLAN_FILENAME), "utf8")).toBe("keep")
  })
})

describe("the patch plan follows the latest audit that could be read", () => {
  const ONE = audit(advisory({ id: 1, module_name: "lodash", vulnerable_versions: "<4.17.21", patched_versions: ">=4.17.21" }))

  it("a clean audit removes the previous audit's plan; an audit that could not be read leaves it", () => {
    const r = root()
    writeFileSync(join(r, "package.json"), '{"name":"x"}\n')
    const planPath = join(r, DEFEND_DIR, PATCH_PLAN_FILENAME)
    const defendWith = (path: string): void => {
      runDefender({ root: r, apply: true, platform: "linux", env: {}, advisoriesPath: path })
    }

    defendWith(auditFile(r, ONE))
    expect(readFileSync(planPath, "utf8")).toContain("lodash")
    defendWith(join(r, "no-such-audit.json"))
    expect(readFileSync(planPath, "utf8")).toContain("lodash")
    defendWith(auditFile(r, "not json"))
    expect(readFileSync(planPath, "utf8")).toContain("lodash")

    defendWith(auditFile(r, JSON.stringify({ advisories: {} })))
    expect(existsSync(planPath)).toBe(false)
  })
})

describe("a hostile audit file cannot flood or widen the plan", () => {
  it("drops an entry whose vulnerable range is empty after cleaning, so no override matches every version", () => {
    expect(parseAudit(audit(advisory({ vulnerable_versions: "\u0001\u0002" })))).toEqual([])
  })

  it("keeps one entry per advisory id", () => {
    const text = audit(
      advisory({ id: 1, github_advisory_id: "GHSA-aaaa-bbbb-cccc" }),
      advisory({ id: 2, github_advisory_id: "GHSA-aaaa-bbbb-cccc", module_name: "other" })
    )
    expect(parseAudit(text)).toHaveLength(1)
  })

  it("reports at most 500 advisories and names the rest as not reported", () => {
    const r = root()
    const entries = Array.from({ length: 503 }, (_, i) => advisory({ id: 1000 + i, module_name: `pkg${i}` }))
    const o = checkAdvisories(ctx(r, auditFile(r, audit(...entries))))
    expect(o.ran).toBe(true)
    expect(o.findings).toHaveLength(500)
    expect(o.skipped).toBe("partial: 3 advisory(ies) over the limit of 500 were not reported")
  })
})
