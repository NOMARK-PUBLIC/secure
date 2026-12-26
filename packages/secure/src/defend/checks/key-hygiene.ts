// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Intent: assess the key material the inventory found: loose file modes on private keys,
// ledgers and secret stores, a loose private directory, a loose secret store at the estate
// root, symlinked or old keys, and keys that git tracks or does not ignore.
// Failure Mode: never throws and never writes. An internal error returns ran=false with the
// reason. Outside a git work tree, when git fails or times out for a key, and when a listed
// directory is a symbolic link or could not be listed (attrs.unlisted), the rules that
// depend on what could not be seen are named in skipped and unjudged, never counted clean;
// the reason names the directories. A linked file hides nothing but itself: its own mode and
// age say nothing about its target, so only the rules that would have read them are left
// unjudged (key-file-mode and key-age for a key, key-file-mode for another private file,
// secret-store-mode for a root secret store), the path is named, and a linked key is also
// reported as key-symlink. A weakness open on a file therefore does not close when a link
// takes the file's place.
// Validation: pnpm exec vitest run src/defend/__tests__/checks.test.ts
// src/defend/__tests__/checks-partial.test.ts src/defend/__tests__/checks-unlisted.test.ts
// src/defend/__tests__/checks-loop.test.ts passes.
// Trust Boundary: the estate may be hostile. git runs without a shell, with fsmonitor
// blanked, so the repository's fsmonitor setting cannot run a program; ls-files takes the asset path as
// a literal pathspec, so a path cannot act as a pattern.
// Invariants: summaries carry rule names, estate-relative paths, modes and day counts only.

import { spawnSync } from "node:child_process"
import type { SpawnSyncReturns } from "node:child_process"
import type { Asset, CheckContext, CheckOutcome, Finding } from "../types.js"

const PRIVATE = ".nomark/private"
const PRIVATE_PREFIX = `${PRIVATE}/`
export const VAULT_DIR = `${PRIVATE}/dlp-tokenize`
const MEMORY_KEY = ".nomark/private/memory-integrity.key"
const DAY_MS = 86_400_000
const GIT_RULES = ["key-tracked-by-git", "key-not-ignored"]
const KEY_RULES = ["key-file-mode", "key-age", ...GIT_RULES]
const NAMED_PATHS = 3

export type HiddenDirs = { readonly linked: readonly string[]; readonly unlisted: readonly string[] }

/** The listed state directories whose contents the inventory could not see: a link stands there, or it could not be listed. */
export function hiddenDirs(ctx: CheckContext, keys?: readonly string[]): HiddenDirs {
  const dirs = ctx.state.assets.filter((a) => a.kind === "state-dir" && (keys === undefined || keys.includes(a.key)))
  return {
    linked: dirs.filter((a) => a.attrs["is_symlink"] === true).map((a) => a.key),
    unlisted: dirs.filter((a) => a.attrs["is_symlink"] !== true && a.attrs["unlisted"] === true).map((a) => a.key),
  }
}

/** The first few paths, then a count of the rest. */
export function namePaths(paths: readonly string[]): string {
  const head = paths.slice(0, NAMED_PATHS).join(", ")
  return paths.length > NAMED_PATHS ? `${head} and ${paths.length - NAMED_PATHS} more` : head
}

/** The partial reasons for directories the inventory could not see into, naming them. */
export function hiddenReasons(hidden: HiddenDirs): readonly string[] {
  const reasons: string[] = []
  if (hidden.linked.length > 0) {
    reasons.push(`partial: nothing under ${namePaths(hidden.linked)} was assessed: a symbolic link stands where a directory should be`)
  }
  if (hidden.unlisted.length > 0) {
    reasons.push(`partial: ${namePaths(hidden.unlisted)} could not be listed in full, so what is under it was not assessed`)
  }
  return reasons
}

// What a directory the inventory could not see into hides. A link's own mode says nothing about what it
// points at; a real directory that could not be listed still has its own mode judged. Everything is under
// the estate root, so a root not seen in full hides every rule.
function hiddenRules(key: string, linked: boolean): readonly string[] {
  if (key === ".") return ["secret-store-mode", "private-dir-mode", ...KEY_RULES]
  if (key === VAULT_DIR) return ["key-file-mode"]
  return key === PRIVATE && !linked ? KEY_RULES : ["private-dir-mode", ...KEY_RULES]
}

/** The rules that judge a file by its own mode or age. For a linked file they cannot be judged, and no other rule is touched. */
function ownRules(a: Asset): readonly string[] {
  if (a.key.startsWith(PRIVATE_PREFIX)) {
    if (a.kind === "key") return ["key-file-mode", "key-age"]
    return a.kind === "ledger" || a.kind === "secret-store" ? ["key-file-mode"] : []
  }
  return a.kind === "secret-store" ? ["secret-store-mode"] : []
}

export function runGit(root: string, args: readonly string[]): SpawnSyncReturns<string> {
  return spawnSync("git", ["-c", "core.fsmonitor=", "--no-optional-locks", ...args], {
    cwd: root,
    // GIT_DIR, GIT_WORK_TREE and their kin would point git at a repository other than the estate.
    env: Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith("GIT_"))),
    encoding: "utf8",
    timeout: 10000,
    maxBuffer: 64 * 1024 * 1024,
  })
}

function looseMode(a: Asset): string | null {
  const mode = a.attrs["mode"]
  if (typeof mode !== "string" || !/^[0-7]+$/.test(mode)) return null
  return (parseInt(mode, 8) & 0o077) !== 0 ? mode : null
}

function finding(
  rule: string,
  severity: Finding["severity"],
  key: string,
  summary: string,
  remediation: Finding["remediation"],
  escalation: string | null
): Finding {
  return { check: "key-hygiene", rule, severity, asset_keys: [key], summary, remediation, escalation }
}

function partial(findings: Finding[], reasons: readonly string[], unjudged: readonly string[]): CheckOutcome {
  if (reasons.length === 0) return { check: "key-hygiene", ran: true, findings, skipped: null }
  return { check: "key-hygiene", ran: true, findings, skipped: reasons.join("; "), unjudged: [...new Set(unjudged)] }
}

function assess(ctx: CheckContext): CheckOutcome {
  const findings: Finding[] = []
  const keys = ctx.state.assets.filter((a) => a.kind === "key")
  const hidden = hiddenDirs(ctx)
  const reasons: string[] = [...hiddenReasons(hidden)]
  const unjudged: string[] = [
    ...hidden.linked.flatMap((key) => hiddenRules(key, true)),
    ...hidden.unlisted.flatMap((key) => hiddenRules(key, false)),
  ]

  const linkedFiles: string[] = []
  for (const a of ctx.state.assets) {
    // No worker changes modes through a link, and a linked file's own mode and age say nothing about its target.
    if (a.attrs["is_symlink"] === true) {
      const own = ownRules(a)
      if (own.length > 0) {
        linkedFiles.push(a.key)
        unjudged.push(...own)
      }
      if (a.kind === "state-dir") {
        findings.push(
          finding(
            "private-dir-symlink",
            "high",
            a.key,
            `directory ${a.key} is a symbolic link`,
            null,
            "this directory is a symbolic link, so nothing under it was assessed; replace it with a real directory"
          )
        )
      }
      continue
    }
    const mode = looseMode(a)
    if (mode === null) continue
    if (a.kind === "state-dir" && a.key === PRIVATE) {
      findings.push(
        finding("private-dir-mode", "high", a.key, `private directory ${a.key} has mode ${mode} with group or other bits`, "fs-harden", null)
      )
    } else if ((a.kind === "key" || a.kind === "ledger" || a.kind === "secret-store") && a.key.startsWith(PRIVATE_PREFIX)) {
      findings.push(finding("key-file-mode", "high", a.key, `${a.kind} file ${a.key} has mode ${mode} with group or other bits`, "fs-harden", null))
    } else if (a.kind === "secret-store") {
      findings.push(finding("secret-store-mode", "medium", a.key, `secret store ${a.key} has mode ${mode} with group or other bits`, "fs-harden", null))
    }
  }

  if (linkedFiles.length > 0) reasons.push(`partial: not assessed through a symbolic link: ${namePaths(linkedFiles)}`)

  for (const a of keys) {
    if (a.attrs["is_symlink"] === true) {
      findings.push(
        finding("key-symlink", "high", a.key, `key path ${a.key} is a symbolic link`, null, "a key path is a symbolic link; replace it with a regular file")
      )
      continue
    }
    const mtime = a.attrs["mtime_ms"]
    if (typeof mtime !== "number") continue
    const days = Math.floor((ctx.now.getTime() - mtime) / DAY_MS)
    if (ctx.now.getTime() - mtime <= ctx.maxKeyAgeDays * DAY_MS) continue
    const summary = `key ${a.key} is ${days} days old, over the ${ctx.maxKeyAgeDays}-day limit`
    findings.push(
      a.key === MEMORY_KEY
        ? finding("key-age", "medium", a.key, summary, "rotate-memory-key", null)
        : finding("key-age", "low", a.key, summary, null, "no rotation worker exists for this key in this release")
    )
  }

  const tree = runGit(ctx.root, ["rev-parse", "--is-inside-work-tree"])
  if (tree.status !== 0 || tree.stdout.trim() !== "true") {
    return partial(findings, [...reasons, "git rules not evaluated: not a git work tree"], [...unjudged, ...GIT_RULES])
  }

  // Only the documented exit codes are answers: ls-files 0 tracked, 1 not tracked; check-ignore 0 ignored,
  // 1 not ignored. Anything else (a fatal error, a timeout, a signal) is git not answering.
  let unanswered = 0
  for (const a of keys) {
    const tracked = runGit(ctx.root, ["--literal-pathspecs", "ls-files", "--error-unmatch", "--", a.key]).status
    const ignored = tracked === 1 ? runGit(ctx.root, ["check-ignore", "-q", "--", a.key]).status : 0
    if ((tracked !== 0 && tracked !== 1) || (ignored !== 0 && ignored !== 1)) {
      unanswered++
    } else if (tracked === 0) {
      findings.push(
        finding(
          "key-tracked-by-git",
          "critical",
          a.key,
          `key ${a.key} is tracked by git`,
          null,
          a.key === MEMORY_KEY
            ? "this key is in git history: run 'nomark-secure defend rotate memory-key --exposure' and remove it from history; an ignore entry does not help"
            : "this key is in git history: rotate it and remove it from history; an ignore entry does not help"
        )
      )
    } else if (ignored === 1) {
      findings.push(
        finding(
          "key-not-ignored",
          "medium",
          a.key,
          `key ${a.key} is not covered by an ignore rule`,
          null,
          "add an ignore rule for this path; changing a tracked ignore file is the owner's call"
        )
      )
    }
  }
  if (unanswered > 0) {
    reasons.push(`partial: git rules not evaluated for ${unanswered} key(s): git did not answer`)
    unjudged.push(...GIT_RULES)
  }

  return partial(findings, reasons, unjudged)
}

export function checkKeyHygiene(ctx: CheckContext, platform: string = process.platform): CheckOutcome {
  if (platform === "win32") {
    return { check: "key-hygiene", ran: false, findings: [], skipped: "POSIX file modes are not available on win32" }
  }
  try {
    return assess(ctx)
  } catch (err) {
    return { check: "key-hygiene", ran: false, findings: [], skipped: `internal error: ${err instanceof Error ? err.name : "unknown"}` }
  }
}
