// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Intent: find secret-shaped values in files git tracks, wherever they are in the tree,
// and plaintext DLP token vaults that outlived their session.
// Failure Mode: never throws and never writes. Outside a git work tree, or when git fails,
// the tracked-file scan is named as not done and only the vault rule is judged. A scan
// stopped by its caps, a file over the per-file limit, a tracked file that could not be read
// (missing from the working tree, a link or special file there, or reached through a linked
// directory), and a file the detector faulted on each name the result partial, with a count
// and the first few paths; none of them is counted clean. A vault directory that is a link
// or could not be listed, or that lies under one, leaves the vault rule unjudged and names
// the directory.
// Validation: pnpm exec vitest run src/defend/__tests__/checks.test.ts
// src/defend/__tests__/checks-partial.test.ts src/defend/__tests__/checks-redact-fault.test.ts passes.
// Trust Boundary: tracked files are untrusted. A path is opened only when no component of it
// is a symbolic link, through files.ts (one open, no blocking on a special file, bounded by
// the size of the opened file), and git runs through runGit (no shell, fsmonitor blanked,
// GIT_* dropped). What git tracks as a link is not content and is skipped; a submodule entry
// holds no content of this repository and is out of scope.
// Invariants: a summary carries the tracked path, a count and detector ids only, never
// matched text or a span hash.

import { redact } from "../../redact/index.js"
import { readBounded } from "../files.js"
import { resolveInside, ScopeError } from "../scope.js"
import type { CheckContext, CheckOutcome, Finding } from "../types.js"
import { hiddenDirs, hiddenReasons, namePaths, runGit, VAULT_DIR } from "./key-hygiene.js"

export type ScanLimits = { readonly maxFileBytes: number; readonly maxFiles: number; readonly maxTotalBytes: number }

// lazy: each file is read whole, ceiling 32 MiB per file and 1 GiB per run, upgrade trigger: a tracked
// text file over the per-file limit keeps this check partial on an estate; scan it in chunks then.
const DEFAULT_LIMITS: ScanLimits = { maxFileBytes: 32 * 1024 * 1024, maxFiles: 50_000, maxTotalBytes: 1024 * 1024 * 1024 }
const VAULT_PREFIX = `${VAULT_DIR}/`
const VAULT_MAX_AGE_MS = 24 * 3_600_000
const BINARY_PROBE_BYTES = 8192
const RULE = "secret-in-tracked-file"
const VAULT_RULE = "stale-dlp-vault"
// Index modes that hold no file content of this repository: a symbolic link and a submodule.
const NOT_CONTENT = new Set(["120000", "160000"])

function staleVaults(ctx: CheckContext): Finding[] {
  return ctx.state.assets
    .filter((a) => {
      const mtime = a.attrs["mtime_ms"]
      return (
        a.kind === "secret-store" &&
        a.key.startsWith(VAULT_PREFIX) &&
        typeof mtime === "number" &&
        ctx.now.getTime() - mtime > VAULT_MAX_AGE_MS
      )
    })
    .map((a) => ({
      check: "secret-exposure",
      rule: VAULT_RULE,
      severity: "medium",
      asset_keys: [a.key],
      summary: `DLP token vault ${a.key} is older than 24 hours`,
      remediation: null,
      escalation: "a plaintext token vault outlived its session; delete it once no session is using it",
    }))
}

/** The file's bytes, or why it was not scanned. A path git tracks as a regular file that is not one now was not read. */
function readTracked(root: string, path: string, maxBytes: number): Buffer | "large" | "unread" {
  let abs: string
  try {
    abs = resolveInside(root, path)
  } catch (err) {
    if (!(err instanceof ScopeError)) throw err
    return "unread"
  }
  const read = readBounded(abs, maxBytes)
  if ("data" in read) return read.data
  return read.refused === "large" ? "large" : "unread"
}

/** Each tracked path once, without the entries that hold no content of this repository. */
function trackedFiles(staged: string): readonly string[] {
  const paths = new Set<string>()
  for (const entry of staged.split("\0")) {
    const tab = entry.indexOf("\t")
    if (tab < 0) continue
    const mode = entry.slice(0, entry.indexOf(" "))
    if (!NOT_CONTENT.has(mode)) paths.add(entry.slice(tab + 1))
  }
  return [...paths]
}

function finish(findings: readonly Finding[], reasons: readonly string[], unjudged: readonly string[]): CheckOutcome {
  if (reasons.length === 0) return { check: "secret-exposure", ran: true, findings, skipped: null }
  return { check: "secret-exposure", ran: true, findings, skipped: reasons.join("; "), unjudged }
}

function assess(ctx: CheckContext, limits: ScanLimits): CheckOutcome {
  // The vaults are listed only through the estate root, .nomark, the private directory and the vault directory itself.
  const hidden = hiddenDirs(ctx, [".", ".nomark", ".nomark/private", VAULT_DIR])
  const vaultReasons = hiddenReasons(hidden)
  const vaultUnjudged = vaultReasons.length > 0 ? [VAULT_RULE] : []

  const tree = runGit(ctx.root, ["rev-parse", "--is-inside-work-tree"])
  const listed = tree.status === 0 && tree.stdout.trim() === "true" ? runGit(ctx.root, ["ls-files", "-s", "-z"]) : null
  if (listed === null || listed.status !== 0) {
    return finish(staleVaults(ctx), ["tracked files not scanned: not a git work tree", ...vaultReasons], [RULE, ...vaultUnjudged])
  }

  const findings: Finding[] = []
  const reasons: string[] = []
  let files = 0
  let bytes = 0
  const large: string[] = []
  const unread: string[] = []
  const faulted: string[] = []
  for (const path of trackedFiles(listed.stdout)) {
    if (files >= limits.maxFiles || bytes >= limits.maxTotalBytes) {
      reasons.push(`partial: scan caps reached after ${files} files`)
      break
    }
    const buf = readTracked(ctx.root, path, limits.maxFileBytes)
    if (buf === "large") large.push(path)
    if (buf === "unread") unread.push(path)
    if (typeof buf === "string") continue
    files++
    bytes += buf.length
    if (buf.subarray(0, BINARY_PROBE_BYTES).includes(0)) continue
    const { matches, error } = redact(buf.toString("utf8"))
    // The detector fails open: a fault returns no matches. That file was not scanned.
    if (error !== undefined) faulted.push(path)
    if (matches.length === 0) continue
    const detectors = [...new Set(matches.map((m) => m.detector))].sort()
    findings.push({
      check: "secret-exposure",
      rule: RULE,
      severity: "critical",
      asset_keys: [path],
      summary: `${matches.length} secret-shaped value(s) in ${path}; detectors: ${detectors.join(", ")}`,
      remediation: null,
      escalation:
        "rotate this credential at its issuer and remove it from history; rotating an external credential is an owner action",
    })
  }

  if (large.length > 0) reasons.push(`partial: ${large.length} tracked file(s) over ${limits.maxFileBytes} bytes were not scanned: ${namePaths(large)}`)
  if (unread.length > 0) reasons.push(`partial: ${unread.length} tracked file(s) could not be read: ${namePaths(unread)}`)
  if (faulted.length > 0) reasons.push(`partial: the detector faulted on ${faulted.length} file(s): ${namePaths(faulted)}`)
  const unjudged = [...(reasons.length > 0 ? [RULE] : []), ...vaultUnjudged]
  return finish([...findings, ...staleVaults(ctx)], [...reasons, ...vaultReasons], unjudged)
}

export function checkSecretExposure(ctx: CheckContext, limits: ScanLimits = DEFAULT_LIMITS): CheckOutcome {
  try {
    return assess(ctx, limits)
  } catch (err) {
    return { check: "secret-exposure", ran: false, findings: [], skipped: `internal error: ${err instanceof Error ? err.name : "unknown"}` }
  }
}
