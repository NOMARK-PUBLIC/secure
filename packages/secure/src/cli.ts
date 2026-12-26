#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// nomark-secure CLI (F-073 SEC-US-005) — standalone, zero-harness-assumption
// entry point over the classify/redact/policy engines.
//
//   nomark-secure init            scaffold .nomark/policy/ + hook wiring
//   nomark-secure scan <file|dir> classify inbound content for injection
//   nomark-secure redact <file>   run the secrets-egress detector suite
//   nomark-secure policy [opts]   evaluate a tool call against secure-policy.json
//   nomark-secure doctor          report active guard status
//
// Every command is self-contained: none require the NOMARK harness, a
// settings.json, or any prior `.nomark/` state — `init` creates what's needed.

import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs"
import { join, relative, resolve, sep } from "node:path"
import { parseArgs } from "node:util"
import { classify } from "./classify/index.js"
import { seedSurfaces, verifySurfaces } from "./canary/index.js"
import {
  attestMemory,
  loadOrCreateMemoryKey,
  MemoryLedgerIntegrityError,
  recordMemoryWrite,
  verifyMemory,
} from "./memory/index.js"
import type { MemorySurface } from "./memory/index.js"
import {
  compilePolicy,
  exportCedar,
  exportRego,
  loadHierarchy,
  PolicyCompileError,
} from "./dlp/policy/index.js"
import { scanDir } from "./dlp/scan/index.js"
import { runDefendCommand } from "./defend/command.js"
import { checkRouteGrants, type ModelRoutesFile } from "./governance/grants.js"
import { pinReport, pinsHold, readGovernanceFiles } from "./governance/pins.js"
import { EMPTY_POLICY, evaluatePolicy, loadSecurePolicy } from "./policy/index.js"
import type { SecurePolicyFile, SettingsDenyList, ToolCallContext } from "./policy/index.js"
import { redact } from "./redact/index.js"

const POLICY_FILENAME = "secure-policy.json"
const IGNORED_DIR_NAMES = new Set(["node_modules", ".git", "dist", ".nomark"])

function policyDir(root: string): string {
  return join(root, ".nomark", "policy")
}

function policyFilePath(root: string): string {
  return join(policyDir(root), POLICY_FILENAME)
}

function hooksFilePath(root: string): string {
  return join(policyDir(root), "hooks.json")
}

function cmdInit(root: string): number {
  const dir = policyDir(root)
  mkdirSync(dir, { recursive: true })

  const pf = policyFilePath(root)
  if (!existsSync(pf)) {
    writeFileSync(pf, `${JSON.stringify(EMPTY_POLICY, null, 2)}\n`, "utf8")
  }

  const hf = hooksFilePath(root)
  if (!existsSync(hf)) {
    const hookWiring = {
      _doc:
        "nomark-secure hook wiring — reference config for wiring this CLI into a hook-capable harness (e.g. Claude Code settings.json PreToolUse/PostToolUse). Requires no pre-existing NOMARK harness state.",
      hooks: {
        PreToolUse: [{ hookId: "secure-pre-tool-use", run: "nomark-secure policy" }],
        PostToolUse: [{ hookId: "secure-post-tool-use", run: "nomark-secure scan" }],
      },
    }
    writeFileSync(hf, `${JSON.stringify(hookWiring, null, 2)}\n`, "utf8")
  }

  console.log(`nomark-secure: initialized ${dir}`)
  return 0
}

function walk(target: string): string[] {
  const st = statSync(target)
  if (st.isFile()) return [target]
  if (!st.isDirectory()) return []
  const out: string[] = []
  for (const entry of readdirSync(target, { withFileTypes: true })) {
    if (IGNORED_DIR_NAMES.has(entry.name)) continue
    const full = join(target, entry.name)
    if (entry.isDirectory()) out.push(...walk(full))
    else if (entry.isFile()) out.push(full)
  }
  return out
}

function cmdScan(target: string): number {
  const resolved = resolve(target)
  if (!existsSync(resolved)) {
    console.error(`nomark-secure scan: no such file or directory: ${target}`)
    return 2
  }
  const files = walk(resolved)
  let suspicious = 0
  let scanned = 0
  for (const file of files) {
    let content: string
    try {
      content = readFileSync(file, "utf8")
    } catch {
      continue // unreadable (e.g. binary/permission) — skip, not a scan failure
    }
    scanned++
    const result = classify(content, { source: file })
    if (result.verdict === "suspicious") {
      suspicious++
      console.log(`SUSPICIOUS ${file} (${result.category ?? "unknown"}, rule=${result.matchedRule ?? "?"})`)
    } else {
      console.log(`benign      ${file}`)
    }
  }
  if (suspicious > 0) {
    console.log(`nomark-secure scan: ${suspicious} suspicious of ${scanned} file(s) scanned`)
    return 1
  }
  console.log(`nomark-secure scan: clean (${scanned} file(s) scanned)`)
  return 0
}

function cmdRedact(target: string): number {
  const resolved = resolve(target)
  if (!existsSync(resolved) || !statSync(resolved).isFile()) {
    console.error(`nomark-secure redact: no such file: ${target}`)
    return 2
  }
  const content = readFileSync(resolved, "utf8")
  const result = redact(content)
  if (!result.redacted) {
    console.log(`nomark-secure redact: no secrets detected in ${target}`)
    return 0
  }
  for (const m of result.matches) {
    console.log(`REDACTED ${m.detector} (span_hash=${m.span_hash.slice(0, 12)}…)`)
  }
  console.log(`nomark-secure redact: ${result.matches.length} match(es) in ${target}`)
  return 0
}

function cmdPolicy(
  root: string,
  args: { tool?: string; command?: string; file?: string; deny?: string[] }
): number {
  if (!args.tool) {
    console.error("usage: nomark-secure policy --tool <ToolName> [--command <cmd>] [--file <path>]")
    return 2
  }
  const pf = policyFilePath(root)
  const policy: SecurePolicyFile = existsSync(pf) ? loadSecurePolicy(pf) : EMPTY_POLICY
  const denyList: SettingsDenyList = args.deny ?? []
  const ctx: ToolCallContext = { toolName: args.tool, command: args.command, filePath: args.file }
  const result = evaluatePolicy(ctx, policy, denyList)
  console.log(`${result.verdict.toUpperCase()} ${result.reason} (source: ${result.source})`)
  return result.verdict === "deny" ? 1 : 0
}

function cmdPolicyCompile(root: string, args: { to?: string; dir?: string }): number {
  const dir = args.dir ? resolve(args.dir) : policyDir(root)
  let compiled
  try {
    compiled = compilePolicy(loadHierarchy(dir))
  } catch (err) {
    if (err instanceof PolicyCompileError) {
      console.error(`nomark-secure policy compile: ${err.message}`)
      return 1
    }
    throw err
  }
  switch (args.to) {
    case "rego":
      console.log(exportRego(compiled))
      return 0
    case "cedar":
      console.log(exportCedar(compiled))
      return 0
    case undefined:
      console.log(JSON.stringify({ levels: compiled.levels, matrix: compiled.matrix }, null, 2))
      return 0
    default:
      console.error(`nomark-secure policy compile: unknown --to target "${args.to}" (rego|cedar)`)
      return 2
  }
}

function cmdDlpScan(target: string): number {
  const resolved = resolve(target)
  if (!existsSync(resolved)) {
    console.error(`nomark-secure dlp scan: no such file or directory: ${target}`)
    return 2
  }
  const report = scanDir(resolved)
  for (const [cls, count] of Object.entries(report.countsByClass)) {
    console.log(`${cls}: ${count} finding(s)`)
  }
  if (report.filesWithFindings > 0) {
    console.log(
      `nomark-secure dlp scan: ${report.findings.length} finding(s) in ${report.filesWithFindings} of ${report.scanned} file(s) scanned`
    )
    return 1
  }
  console.log(`nomark-secure dlp scan: clean (${report.scanned} file(s) scanned)`)
  return 0
}

const MEMORY_SURFACES = new Set<MemorySurface>(["memory", "instincts", "lessons", "mee-ledger"])

function toPosix(p: string): string {
  return sep === "/" ? p : p.split(sep).join("/")
}

function cmdMemory(root: string, rest: string[]): number {
  const sub = rest[0]
  switch (sub) {
    case "attest": {
      const { attested } = attestMemory(root)
      console.log(`nomark-secure memory: attested ${attested} surface record(s) as trusted baseline`)
      return 0
    }
    case "record": {
      const { values } = parseArgs({
        args: rest.slice(1),
        options: { surface: { type: "string" }, path: { type: "string" } },
      })
      if (!values.surface || !values.path) {
        console.error(
          "usage: nomark-secure memory record --surface <memory|instincts|lessons|mee-ledger> --path <file>"
        )
        return 2
      }
      if (!MEMORY_SURFACES.has(values.surface as MemorySurface)) {
        console.error(`nomark-secure memory record: unknown surface "${values.surface}"`)
        return 2
      }
      const abs = resolve(values.path)
      if (!existsSync(abs) || !statSync(abs).isFile()) {
        console.error(`nomark-secure memory record: no such file: ${values.path}`)
        return 2
      }
      const key = loadOrCreateMemoryKey(root)
      const rec = recordMemoryWrite(
        root,
        {
          surface: values.surface as MemorySurface,
          path: toPosix(relative(root, abs)),
          content: readFileSync(abs, "utf8"),
        },
        key
      )
      console.log(`nomark-secure memory: recorded ${rec.surface} ${rec.path} (hash=${rec.hash.slice(0, 12)}…)`)
      return 0
    }
    case "verify": {
      let report
      try {
        report = verifyMemory(root)
      } catch (err) {
        if (err instanceof MemoryLedgerIntegrityError) {
          console.error(`nomark-secure memory verify: ${err.message}`)
          return 1
        }
        throw err
      }
      for (const s of report.surfaces) {
        console.log(`${s.ok ? "[ok]  " : "[FAIL]"} ${s.surface} ${s.path}`)
      }
      if (!report.ok) {
        console.log("nomark-secure memory verify: FAILED — surface content does not match the ledger")
        return 1
      }
      console.log(
        `nomark-secure memory verify: ok (${report.chainVerified} chained record(s), ${report.surfaces.length} file surface(s))`
      )
      return 0
    }
    default:
      console.error(`nomark-secure memory: unknown subcommand "${sub ?? ""}" (attest|record|verify)`)
      return 2
  }
}

function parseSurfaceList(raw?: string): string[] | undefined {
  if (!raw) return undefined
  const names = raw
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0)
  return names.length > 0 ? names : undefined
}

function cmdCanarySeed(root: string, args: { surface?: string; root?: string }): number {
  const target = args.root ? resolve(args.root) : root
  const report = seedSurfaces(target, { surfaces: parseSurfaceList(args.surface) })
  for (const s of report.files) {
    if (s.seeded) console.log(`seeded  ${s.path}`)
  }
  console.log(
    `nomark-secure canary seed: ${report.seeded} seeded, ${report.alreadyPresent} already present`
  )
  return 0
}

function cmdCanaryVerify(root: string, args: { surface?: string; root?: string }): number {
  const target = args.root ? resolve(args.root) : root
  const report = verifySurfaces(target, { surfaces: parseSurfaceList(args.surface) })
  for (const s of report.surfaces) {
    const status = s.missing.length === 0 ? "ok      " : "TAMPERED"
    console.log(`${status} ${s.surface} (${s.withCanary}/${s.total} canary)`)
    for (const m of s.missing) console.log(`  MISSING ${m}`)
  }
  if (!report.ok) {
    console.error(
      `nomark-secure canary verify: ${report.totalMissing} surface file(s) missing a canary`
    )
    return 1
  }
  console.log("nomark-secure canary verify: all memory surfaces intact")
  return 0
}

function cmdDoctor(root: string): number {
  const pf = policyFilePath(root)
  const hf = hooksFilePath(root)
  const guards: Array<{ name: string; active: boolean; detail: string }> = [
    {
      name: "policy",
      active: existsSync(pf),
      detail: existsSync(pf) ? pf : "not initialized — run `nomark-secure init`",
    },
    {
      name: "hooks",
      active: existsSync(hf),
      detail: existsSync(hf) ? hf : "not initialized — run `nomark-secure init`",
    },
    { name: "classify", active: true, detail: "injection classifier (scan) available" },
    { name: "redact", active: true, detail: "secrets egress detector suite (redact) available" },
  ]
  for (const g of guards) {
    console.log(`${g.active ? "[active]  " : "[inactive]"} ${g.name}: ${g.detail}`)
  }
  return 0
}

function cmdPins(root: string, args: { json?: boolean; strict?: boolean }): number {
  const { files, links, unreadable } = readGovernanceFiles(root)
  const report = pinReport(files, unreadable, links)
  const drift = report.names.filter((n) => n.groups.length > 1)
  if (args.json) {
    console.log(JSON.stringify(report, null, 2))
  } else {
    for (const name of report.names) {
      console.log(`${name.name}: ${name.groups.length} distinct ${name.groups.length === 1 ? "copy" : "copies"}`)
      for (const group of name.groups) {
        console.log(`  ${group.sha256.slice(0, 12)}  ${group.paths.join(", ")}`)
      }
    }
    for (const pin of report.pins) {
      console.log(`${pin.ok ? "[pin ok]  " : "[pin FAIL]"} ${pin.path} -> ${pin.source ?? "malformed header"}`)
    }
    for (const link of report.links) console.log(`[link] ${link.path} -> ${link.target}`)
    for (const path of report.unreadable) console.log(`[unreadable] ${path}`)
  }
  if (!pinsHold(report)) return 1
  return args.strict && drift.length > 0 ? 1 : 0
}

function cmdGrants(root: string, args: { routes?: string }): number {
  const file = resolve(root, args.routes ?? join(".nomark", "config", "model-routes.json"))
  let routes: ModelRoutesFile
  try {
    routes = JSON.parse(readFileSync(file, "utf8")) as ModelRoutesFile
  } catch (error) {
    console.error(`nomark-secure grants: cannot read ${file}: ${(error as Error).message}`)
    return 2
  }
  const findings = checkRouteGrants(routes)
  for (const f of findings) {
    const detail = f.field ? ` ${f.field}: declared ${JSON.stringify(f.declared)}, observed ${JSON.stringify(f.observed)}` : ""
    console.log(`[${f.problem}] ${f.route}${detail}`)
  }
  if (findings.length === 0) console.log("every agent route matches its declared grants")
  return findings.length === 0 ? 0 : 1
}

function printUsage(): void {
  console.error(
    [
      "usage: nomark-secure <command> [args]",
      "",
      "commands:",
      "  init                    scaffold .nomark/policy/ + hook wiring",
      "  scan <file|dir>         classify inbound content for injection",
      "  redact <file>           run the secrets-egress detector suite",
      "  policy --tool <name> [--command <cmd>] [--file <path>]",
      "                          evaluate a tool call against secure-policy.json",
      "  policy compile [--to rego|cedar] [--dir <policyDir>]",
      "                          compile the constitutional data-guard hierarchy",
      "  dlp scan <file|dir>     classify content for data-guard findings (pii/phi/pci/…)",
      "  memory attest           grandfather current memory surfaces as a trusted baseline",
      "  memory record --surface <s> --path <file>",
      "                          record a signed write event for a memory surface",
      "  memory verify           verify the memory-integrity ledger + surface content",
      "  canary seed [--surface <names>] [--root <path>]",
      "                          seed do-not-train canaries across memory surfaces",
      "  canary verify [--surface <names>] [--root <path>]",
      "                          verify canary integrity; non-zero on tamper/absence",
      "  pins [--json] [--strict]",
      "                          group governance-file copies by hash and verify pin headers",
      "  grants [--routes <file>]",
      "                          check model-routes.json against the declared route grants",
      "  doctor                  report active guard status",
      "  defend run [--apply] [--advisories <file>] [--json]",
      "                          list, assess, harden and retest the estate; plan only without --apply",
      "  defend status|approve <id>|deny <id>|verify [--recover]",
      "                          what is open, owner decisions, and the decision ledger",
      "  defend monitor <access-log>... | defend triage",
      "                          report attack-agent behaviour in access logs or on this host",
      "  defend rotate memory-key [--exposure] [--resume]",
      "                          rotate the memory-integrity key (owner only)",
    ].join("\n")
  )
}

function main(argv: string[]): number {
  const [cmd, ...rest] = argv
  const root = process.cwd()

  switch (cmd) {
    case "init":
      return cmdInit(root)
    case "scan": {
      const target = rest[0]
      if (!target) {
        console.error("usage: nomark-secure scan <file|dir>")
        return 2
      }
      return cmdScan(target)
    }
    case "redact": {
      const target = rest[0]
      if (!target) {
        console.error("usage: nomark-secure redact <file>")
        return 2
      }
      return cmdRedact(target)
    }
    case "policy": {
      if (rest[0] === "compile") {
        const { values } = parseArgs({
          args: rest.slice(1),
          options: { to: { type: "string" }, dir: { type: "string" } },
        })
        return cmdPolicyCompile(root, { to: values.to, dir: values.dir })
      }
      const { values } = parseArgs({
        args: rest,
        options: {
          tool: { type: "string" },
          command: { type: "string" },
          file: { type: "string" },
        },
      })
      return cmdPolicy(root, { tool: values.tool, command: values.command, file: values.file })
    }
    case "dlp": {
      if (rest[0] === "scan") {
        const target = rest[1]
        if (!target) {
          console.error("usage: nomark-secure dlp scan <file|dir>")
          return 2
        }
        return cmdDlpScan(target)
      }
      console.error(`nomark-secure dlp: unknown subcommand "${rest[0]}"`)
      printUsage()
      return 2
    }
    case "memory":
      return cmdMemory(root, rest)
    case "canary": {
      const sub = rest[0]
      if (sub !== "seed" && sub !== "verify") {
        console.error("usage: nomark-secure canary <seed|verify> [--surface <names>] [--root <path>]")
        return 2
      }
      const { values } = parseArgs({
        args: rest.slice(1),
        options: { surface: { type: "string" }, root: { type: "string" } },
      })
      return sub === "seed"
        ? cmdCanarySeed(root, { surface: values.surface, root: values.root })
        : cmdCanaryVerify(root, { surface: values.surface, root: values.root })
    }
    case "pins": {
      const { values } = parseArgs({
        args: rest,
        options: { json: { type: "boolean" }, strict: { type: "boolean" } },
      })
      return cmdPins(root, { json: values.json, strict: values.strict })
    }
    case "grants": {
      const { values } = parseArgs({ args: rest, options: { routes: { type: "string" } } })
      return cmdGrants(root, { routes: values.routes })
    }
    case "doctor":
      return cmdDoctor(root)
    case "defend":
      return runDefendCommand(
        rest,
        { stdout: (line) => console.log(line), stderr: (line) => console.error(line) },
        {
          root,
          env: process.env,
          isTTY: process.stdin.isTTY === true && process.stdout.isTTY === true,
          now: () => new Date(),
        }
      )
    case undefined:
    case "-h":
    case "--help":
    case "help":
      printUsage()
      return cmd === undefined ? 2 : 0
    default:
      console.error(`nomark-secure: unknown command "${cmd}"`)
      printUsage()
      return 2
  }
}

/** process.exit drops output still queued on a pipe, so the exit waits for both streams to flush. */
function exitAfterFlush(code: number): void {
  let open = 2
  const flushed = (): void => {
    if (--open === 0) process.exit(code)
  }
  for (const stream of [process.stdout, process.stderr]) {
    // A reader that went away (EPIPE) must not turn into a crash or another exit code.
    stream.on("error", () => undefined)
    stream.write("", flushed)
  }
}

exitAfterFlush(main(process.argv.slice(2)))
