// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// @nomark-ai/secure — canary subpackage barrel (F-074 SEC-US-017).
//
// The "do-not-train" canary system, folded into the package from the standalone
// harness scripts (scripts/canary-{token,inject,verify}.cjs). Seeds and verifies
// canary tokens across every memory surface, incl. the deferred-signing surfaces
// (progress.md, resource graph). The harness .cjs remain as the build-free
// runtime primitive; this module is the canonical library form (parity by test).

export { CANARY_REGEX, generateToken, TOKEN_PREFIX } from "./token.js"
export {
  detectFormat,
  hasCanary,
  seedContent,
} from "./inject.js"
export type { CanaryFormat, SeedResult } from "./inject.js"
export {
  hasCanaryFile,
  seedFile,
  seedSurfaces,
  surfaceFiles,
  verifySurfaces,
} from "./verify.js"
export type {
  SeedFileResult,
  SeedReport,
  SurfaceReport,
  VerifyOptions,
  VerifyReport,
} from "./verify.js"
export {
  DEFAULT_SURFACE_EXTENSIONS,
  MEMORY_SURFACES,
  surfaceByName,
} from "./surfaces.js"
export type { MemorySurface, SurfaceKind } from "./surfaces.js"
