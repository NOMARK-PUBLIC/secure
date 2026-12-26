// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { spawnSync } from "node:child_process"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { afterEach, describe, expect, it } from "vitest"

const PACKAGE = resolve(__dirname, "../../..")
const TSX = join(PACKAGE, "node_modules/.bin/tsx")
const CLI = join(PACKAGE, "src/cli.ts")
const PIPE_BUFFER = 65_536
const roots: string[] = []

afterEach(() => {
  for (const r of roots.splice(0)) rmSync(r, { recursive: true, force: true })
})

function bigLog(): { readonly root: string; readonly log: string } {
  const root = mkdtempSync(join(tmpdir(), "nomark-defend-pipe-"))
  roots.push(root)
  const lines: string[] = []
  for (let s = 0; s < 10_000; s++) {
    lines.push(`10.0.${s >> 8}.${s & 255} - - [02/Dec/2026:10:10:00 +0000] "GET / HTTP/1.1" 200 1 "-" "artex-enrich/1.0"`)
  }
  const log = join(root, "cap.log")
  writeFileSync(log, lines.join("\n") + "\n")
  return { root, log }
}

function cli(root: string, args: readonly string[]): { readonly status: number | null; readonly stdout: string } {
  const r = spawnSync(TSX, [CLI, ...args], {
    cwd: root,
    stdio: ["ignore", "pipe", "pipe"],
    maxBuffer: 64 * 1024 * 1024,
    timeout: 120_000,
    env: { ...process.env, NOMARK_AGENT: undefined, CLAUDECODE: undefined },
  })
  return { status: r.status, stdout: r.stdout.toString("utf8") }
}

describe("the CLI exits only after its output reached the pipe", () => {
  it("delivers a --json report far larger than a pipe buffer whole, with the same exit code", () => {
    const { root, log } = bigLog()
    const r = cli(root, ["defend", "monitor", "--json", log])
    expect(r.status).toBe(1)
    expect(r.stdout.length, "the report must be larger than one pipe buffer for this test to mean anything").toBeGreaterThan(PIPE_BUFFER)
    expect(() => JSON.parse(r.stdout) as unknown, `stdout was ${r.stdout.length} bytes`).not.toThrow()
  }, 180_000)

  it("keeps the trailing summary line of a large text report", () => {
    const { root, log } = bigLog()
    const r = cli(root, ["defend", "monitor", log])
    expect(r.status).toBe(1)
    expect(r.stdout.length).toBeGreaterThan(PIPE_BUFFER)
    expect(r.stdout.split("\n").some((l) => l.startsWith("defend monitor:"))).toBe(true)
  }, 180_000)

  it("keeps exit code 2 for a command it does not know", () => {
    expect(cli(bigLog().root, ["no-such-command"]).status).toBe(2)
  }, 180_000)
})
