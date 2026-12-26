// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Per-repo HMAC key management (SEC-US-014).
//
// The key lives in `.nomark/private/` — gitignored, never committed. It
// auto-generates on the first signed write with a logged announcement
// (lifecycle/rotation is a later story, SEC-US-022). Losing the key does not
// corrupt the ledger; it means the chain must be re-attested against a fresh
// key. `readMemoryKey` never creates — verification must not silently mint a
// key that would make a tampered ledger "verify".

import { randomBytes } from "node:crypto"
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"

export const PRIVATE_DIR = ".nomark/private"
export const KEY_FILENAME = "memory-integrity.key"

export function memoryKeyPath(root: string): string {
  return join(root, PRIVATE_DIR, KEY_FILENAME)
}

export type LoadKeyOptions = {
  /** Sink for the first-write key-generation announcement. Defaults to console.error. */
  readonly announce?: (message: string) => void
}

/** Read the per-repo key, or generate + persist one (0600, gitignored) on first use with a loud announcement. */
export function loadOrCreateMemoryKey(root: string, options: LoadKeyOptions = {}): string {
  const kp = memoryKeyPath(root)
  if (existsSync(kp)) {
    return readFileSync(kp, "utf8").trim()
  }
  const key = randomBytes(32).toString("hex")
  mkdirSync(dirname(kp), { recursive: true })
  writeFileSync(kp, `${key}\n`, { encoding: "utf8", mode: 0o600 })
  const announce = options.announce ?? ((m: string) => console.error(m))
  announce(
    `nomark-secure: generated memory-integrity HMAC key at ${PRIVATE_DIR}/${KEY_FILENAME} ` +
      `(gitignored — never commit; key loss requires re-attest)`
  )
  return key
}

/** Read the per-repo key without ever creating one. Returns null when no key exists. */
export function readMemoryKey(root: string): string | null {
  const kp = memoryKeyPath(root)
  return existsSync(kp) ? readFileSync(kp, "utf8").trim() : null
}
