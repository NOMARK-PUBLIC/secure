// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Intent: inventory the estate's keys, ledgers, secret stores, manifests and the private
// state directory, by name and lstat alone, so the defender knows what it owns.
// Failure Mode: never throws. A missing or vanished entry contributes nothing. A directory
// that could not be listed, or whose entries could not be examined, is never read as empty:
// it is listed as a state-dir asset with attrs.unlisted true (the estate root as "."), so the
// checks leave the rules that depend on it unjudged. A missed asset is unassessed, never
// reported clean.
// Validation: pnpm exec vitest run src/defend/__tests__/discover.test.ts
// src/defend/__tests__/checks-unlisted.test.ts src/defend/__tests__/checks-partial.test.ts passes.
// Trust Boundary: the estate may be attacker-shaped (links, odd names). No file content is
// opened or read, no symbolic link is followed or descended through, and only fixed
// places are listed: the root, .nomark/private and .nomark/private/dlp-tokenize. A link
// where one of those directories should be is listed with is_symlink true.
// Invariants: every key is an estate-relative POSIX path; attrs carry stat facts only;
// the result is sorted by kind then key, so equal trees give deep-equal results.

import { lstatSync, readdirSync } from "node:fs"
import type { Stats } from "node:fs"
import { join, posix } from "node:path"
import type { AssetKind, DiscoveredAsset } from "./types.js"

const PRIVATE = ".nomark/private"
const DLP = `${PRIVATE}/dlp-tokenize`
const MANIFESTS = ["package.json", "pnpm-lock.yaml", "package-lock.json", "pnpm-workspace.yaml"]

/** The entry's stat; null when nothing is there; "blocked" when something may be there and could not be examined. */
function look(root: string, rel: string): Stats | null | "blocked" {
  try {
    return lstatSync(join(root, rel))
  } catch (e) {
    const code = e instanceof Error && "code" in e ? e.code : undefined
    return code === "ENOENT" || code === "ENOTDIR" ? null : "blocked"
  }
}

function asset(kind: AssetKind, key: string, st: Stats, unlisted = false): DiscoveredAsset {
  return {
    kind,
    key,
    attrs: {
      mode: (st.mode & 0o7777).toString(8).padStart(4, "0"),
      size: st.size,
      mtime_ms: Math.trunc(st.mtimeMs),
      // The estate root may itself be reached through a link; only what lies below it is judged as one.
      is_symlink: key !== "." && st.isSymbolicLink(),
      ...(unlisted ? { unlisted: true } : {}),
    },
  }
}

function privateKind(name: string): AssetKind | null {
  if (name.startsWith(".rotation-") || name === "rotation.json") return null
  if (name.endsWith(".key") || name.endsWith(".pem") || name.endsWith("-key.json")) return "key"
  if (name.endsWith(".jsonl")) return "ledger"
  if (name.endsWith(".env")) return "secret-store"
  return null
}

function rootKind(name: string): AssetKind | null {
  if (MANIFESTS.includes(name)) return "manifest"
  if (name !== ".env" && !name.startsWith(".env.")) return null
  if (name.endsWith(".example") || name.endsWith(".sample") || name.endsWith(".template")) return null
  return "secret-store"
}

function vaultKind(name: string): AssetKind | null {
  return name.endsWith(".json") ? "secret-store" : null
}

export function discoverEstate(root: string): readonly DiscoveredAsset[] {
  const found: DiscoveredAsset[] = []

  /** Adds the directory's assets; false when it, or an entry in it that would be an asset, could not be examined. */
  const scan = (dir: string, kindOf: (name: string) => AssetKind | null): boolean => {
    let names: readonly string[]
    try {
      names = readdirSync(join(root, dir))
    } catch {
      return false
    }
    let whole = true
    for (const name of names) {
      const kind = kindOf(name)
      if (kind === null) continue
      const key = dir === "" ? name : posix.join(dir, name)
      const st = look(root, key)
      if (st === "blocked") whole = false
      else if (st !== null && !st.isDirectory()) found.push(asset(kind, key, st))
    }
    return whole
  }

  const top = look(root, "")
  if (top === null || top === "blocked") return []
  const nomark = look(root, ".nomark")
  // .nomark is an entry of the root too: one that could not be examined leaves the root not seen in full.
  if (!scan("", rootKind) || nomark === "blocked") found.push(asset("state-dir", ".", top, true))
  if (nomark === "blocked" || nomark === null) return sorted(found)
  if (nomark.isSymbolicLink()) found.push(asset("state-dir", ".nomark", nomark))
  if (!nomark.isDirectory()) return sorted(found)

  const priv = look(root, PRIVATE)
  if (priv === "blocked") found.push(asset("state-dir", ".nomark", nomark, true))
  if (priv === "blocked" || priv === null) return sorted(found)
  // A link where the private directory should be is listed itself and never looked through.
  let whole = !priv.isDirectory() || scan(PRIVATE, privateKind)
  if (priv.isDirectory()) {
    const dlp = look(root, DLP)
    if (dlp === "blocked") whole = false
    else if (dlp !== null && dlp.isSymbolicLink()) found.push(asset("state-dir", DLP, dlp))
    else if (dlp !== null && dlp.isDirectory() && !scan(DLP, vaultKind)) found.push(asset("state-dir", DLP, dlp, true))
  }
  found.push(asset("state-dir", PRIVATE, priv, !whole))
  return sorted(found)
}

function sorted(found: DiscoveredAsset[]): readonly DiscoveredAsset[] {
  return found.sort((a, b) => (a.kind === b.kind ? (a.key < b.key ? -1 : a.key > b.key ? 1 : 0) : a.kind < b.kind ? -1 : 1))
}
