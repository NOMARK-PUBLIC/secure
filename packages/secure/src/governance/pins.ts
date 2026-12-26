// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Governance-file pins: which copies of CHARTER/NOMARK/CLAUDE/AGENTS agree, and whether
// a pinned copy still matches the hash its header declares.
// Pattern adapted from storytold/craft-anything AGENTS.md (craft-agents source/sha256
// header) (MIT OR Apache-2.0).
//
// Intent: drift between copies of a governance file is visible as hash groups, and a
// copy that carries a pin header proves it is byte-identical to the source it names.
// Failure Mode: reports, never edits. A malformed pin header is a failed pin, not an
// unpinned file. An unreadable file is reported by path and counts as a failure.
// Validation: pnpm --filter @nomark-ai/secure exec vitest run src/governance passes;
// `nomark-secure pins` from the repository root lists the live groups.
// Trust Boundary: reads files under the given root only. A symlinked copy is listed with
// its target and never followed, so a link cannot pull a file from outside the root.
// Performance Shape: one walk of the tree, skipping node_modules, .git, dist and archive
// directories; each matching file is read once.

import { createHash } from "node:crypto";
import { lstatSync, readdirSync, readFileSync, readlinkSync } from "node:fs";
import { join, relative, sep } from "node:path";

export const GOVERNANCE_FILE_NAMES: readonly string[] = ["CHARTER.md", "NOMARK.md", "CLAUDE.md", "AGENTS.md"];

const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "archive", ".next", ".turbo", "coverage"]);
const PIN_LINE = /^<!-- nomark-pin: source=(\S+)@([0-9a-f]{7,40}) sha256=([0-9a-f]{64}) -->\r?\n/;
const PIN_PREFIX = "<!-- nomark-pin:";

export type GovernanceFile = { readonly path: string; readonly content: string };

export type PinCheck = {
  readonly path: string;
  readonly source: string | null;
  readonly commit: string | null;
  readonly declared: string | null;
  readonly actual: string;
  readonly ok: boolean;
};

export type CopyGroup = { readonly sha256: string; readonly paths: readonly string[] };

export type NameReport = { readonly name: string; readonly groups: readonly CopyGroup[] };

export type GovernanceLink = { readonly path: string; readonly target: string };

export type PinReport = {
  readonly names: readonly NameReport[];
  readonly pins: readonly PinCheck[];
  readonly links: readonly GovernanceLink[];
  readonly unreadable: readonly string[];
};

function sha256(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

/** The body a pin covers: everything after the header line, or the whole file when unpinned. */
export function pinnedBody(content: string): string {
  const match = PIN_LINE.exec(content);
  return match ? content.slice(match[0].length) : content;
}

/** Writes a pin header for a copy of `source` at `commit`. */
export function pinContent(body: string, source: string, commit: string): string {
  if (!/^[0-9a-f]{7,40}$/.test(commit)) throw new TypeError("commit must be 7 to 40 lowercase hex characters");
  if (/\s/.test(source) || source.length === 0) throw new TypeError("source must be a path without spaces");
  const unpinned = pinnedBody(body);
  return `<!-- nomark-pin: source=${source}@${commit} sha256=${sha256(unpinned)} -->\n${unpinned}`;
}

/** Checks a file's pin header; null when the file carries no pin at all. */
export function checkPin(file: GovernanceFile): PinCheck | null {
  if (!file.content.startsWith(PIN_PREFIX)) return null;
  const match = PIN_LINE.exec(file.content);
  const actual = sha256(pinnedBody(file.content));
  if (!match) return { path: file.path, source: null, commit: null, declared: null, actual, ok: false };
  const [, source = null, commit = null, declared = null] = match;
  return { path: file.path, source, commit, declared, actual, ok: declared === actual };
}

/** Groups copies of each governance file by the hash of the body they carry. */
export function pinReport(
  files: readonly GovernanceFile[],
  unreadable: readonly string[] = [],
  links: readonly GovernanceLink[] = [],
): PinReport {
  const byName = new Map<string, Map<string, string[]>>();
  const pins: PinCheck[] = [];
  for (const file of files) {
    const name = file.path.split("/").pop() ?? file.path;
    const hash = sha256(pinnedBody(file.content));
    const groups = byName.get(name) ?? new Map<string, string[]>();
    groups.set(hash, [...(groups.get(hash) ?? []), file.path].sort());
    byName.set(name, groups);
    const pin = checkPin(file);
    if (pin) pins.push(pin);
  }
  const names = [...byName.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([name, groups]) => ({
      name,
      groups: [...groups.entries()]
        .map(([hash, paths]) => ({ sha256: hash, paths }))
        .sort((a, b) => b.paths.length - a.paths.length || a.sha256.localeCompare(b.sha256)),
    }));
  return {
    names,
    pins: pins.sort((a, b) => a.path.localeCompare(b.path)),
    links: [...links].sort((a, b) => a.path.localeCompare(b.path)),
    unreadable: [...unreadable].sort(),
  };
}

/** Finds and reads every governance file under `root`, skipping build output and archives. */
export function readGovernanceFiles(
  root: string,
  names: readonly string[] = GOVERNANCE_FILE_NAMES,
): { files: GovernanceFile[]; links: GovernanceLink[]; unreadable: string[] } {
  const wanted = new Set(names);
  const files: GovernanceFile[] = [];
  const links: GovernanceLink[] = [];
  const unreadable: string[] = [];
  const walk = (dir: string): void => {
    let entries: string[];
    try {
      entries = readdirSync(dir);
    } catch {
      unreadable.push(relative(root, dir).split(sep).join("/") || ".");
      return;
    }
    for (const entry of entries.sort()) {
      const full = join(dir, entry);
      const rel = relative(root, full).split(sep).join("/");
      let stat;
      try {
        stat = lstatSync(full);
      } catch {
        unreadable.push(rel);
        continue;
      }
      if (stat.isSymbolicLink()) {
        if (wanted.has(entry)) links.push({ path: rel, target: readlinkSync(full) });
        continue;
      }
      if (stat.isDirectory()) {
        if (!SKIP_DIRS.has(entry)) walk(full);
      } else if (stat.isFile() && wanted.has(entry)) {
        try {
          files.push({ path: rel, content: readFileSync(full, "utf8") });
        } catch {
          unreadable.push(rel);
        }
      }
    }
  };
  walk(root);
  return { files, links, unreadable };
}

/** True when every pin verifies and every file was readable; drift between unpinned copies is reported, not failed. */
export function pinsHold(report: PinReport): boolean {
  return report.unreadable.length === 0 && report.pins.every((pin) => pin.ok);
}
