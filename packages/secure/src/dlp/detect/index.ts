// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// F-074 SEC-US-007 — dlp/detect subtree barrel.
//
// This is a SUBTREE barrel only. The package's public export wiring
// (packages/secure/src/index.ts) is owned by SEC-US-008 and is intentionally
// NOT touched here; downstream consumers deep-import this path until then.

export {
  createDefaultEngine,
  DEFAULT_ENGINE_BOUNDARY,
  DEFAULT_ENGINE_ID,
  DEFAULT_ENGINE_VERSION,
  defaultEngine,
} from "./default-engine.js"

export {
  DEFAULT_DATA_CLASSES,
  mergeDataClasses,
  validateDataClasses,
} from "./data-classes.js"

export { loadDlpPatterns, luhnValid, patternClasses } from "./patterns.js"
export type { CompiledDlpRule } from "./patterns.js"

export {
  createPresidioAdapter,
  PRESIDIO_BOUNDARY,
  PRESIDIO_ID,
} from "./presidio-adapter.js"
export type {
  PresidioAdapterOptions,
  PresidioSpan,
  PresidioTransport,
} from "./presidio-adapter.js"

export type {
  BoundaryGate,
  DataClass,
  DataClassesConfig,
  DetectContext,
  DetectionMatch,
  DetectionResult,
  Detector,
  Sensitivity,
  ValidationResult,
} from "./types.js"
