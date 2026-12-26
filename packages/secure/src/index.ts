// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// @nomark-ai/secure — package root export wiring (F-073 SEC-US-005).
//
// This barrel is the ONLY public entry point (see package.json "exports").
// Bin wiring for the standalone CLI lives in ./cli.ts and is not re-exported
// here — the CLI is a consumer of this module, not part of its public API.

export { classify } from "./classify/index.js"
export type { Category, ClassifyOptions, ClassifyResult, Verdict } from "./classify/index.js"
export { quarantineDir, writeQuarantineRecord } from "./classify/quarantine.js"
export type { QuarantineInput, QuarantineOptions, QuarantineRecord } from "./classify/quarantine.js"

export {
  DETECTORS,
  emitSecurityEvent,
  redact,
  redactForBoundary,
  securityLogPath,
} from "./redact/index.js"
export type {
  Detector,
  EmitOptions,
  EmitResult,
  RedactionMatch,
  RedactResult,
  SecurityBoundary,
} from "./redact/index.js"

export {
  classifyCommand,
  EMPTY_POLICY,
  evaluatePolicy,
  loadSecurePolicy,
  matchesPattern,
  parseSecurePolicy,
} from "./policy/index.js"
export type {
  CommandClassification,
  PolicyResult,
  PolicyVerdict,
  PolicyVerdictSource,
  SecurePolicyFile,
  SecurePolicyRule,
  SettingsDenyList,
  ToolCallContext,
} from "./policy/index.js"

export { DEFAULT_UNTRUSTED_PATHS, isUntrustedPath, loadUntrustedConfig } from "./config/untrusted-paths.js"
export type { UntrustedPathConfig } from "./config/untrusted-paths.js"

export { evaluatePostToolUse, resolveSourceType } from "./adapters/claude-code/post-tool-use.js"
export type {
  PostToolUseAction,
  PostToolUseDecision,
  PostToolUseEvent,
  PostToolUseOptions,
  SourceType,
} from "./adapters/claude-code/post-tool-use.js"

export {
  HOOK_EVENTS as PRE_TOOL_USE_HOOK_EVENTS,
  HOOK_ID as PRE_TOOL_USE_HOOK_ID,
  runPreToolUse,
  toHookResult,
  toToolCallContext,
} from "./adapters/claude-code/pre-tool-use.js"
export type {
  HookRunResult,
  PreToolUseHookInput,
  RunPreToolUseOptions,
} from "./adapters/claude-code/pre-tool-use.js"

// ── Data Guard (Phase 2, F-074) — dlp: detect · policy · tokenize · attest · flow ──
// The public surface of the AI-native DLP layer. Detection is a plugin
// contract (SEC-US-007); the constitutional flow-policy engine is the product
// (SEC-US-009). enforceFlow (SEC-US-008) is the boundary x class enforcement
// entry point, tokenizing via the SEC-US-010 vault and attesting via the
// SEC-US-012 chain. `Detector` from the detect tree is aliased `DlpDetector`
// to avoid colliding with the P1 secrets `Detector`.

export {
  createDefaultEngine,
  createPresidioAdapter,
  DEFAULT_DATA_CLASSES,
  DEFAULT_ENGINE_BOUNDARY,
  DEFAULT_ENGINE_ID,
  DEFAULT_ENGINE_VERSION,
  defaultEngine,
  loadDlpPatterns,
  luhnValid,
  mergeDataClasses,
  patternClasses,
  PRESIDIO_BOUNDARY,
  PRESIDIO_ID,
  validateDataClasses,
} from "./dlp/detect/index.js"
export type {
  BoundaryGate,
  CompiledDlpRule,
  DataClass,
  DataClassesConfig,
  DetectContext,
  DetectionMatch,
  DetectionResult,
  Detector as DlpDetector,
  PresidioAdapterOptions,
  PresidioSpan,
  PresidioTransport,
  Sensitivity,
  ValidationResult,
} from "./dlp/detect/index.js"

export {
  compilePolicy,
  CONSTITUTION,
  CONSTITUTION_INVARIANTS,
  evaluate,
  exportCedar,
  exportRego,
  FLOW_LATTICE,
  isFlowVerdict,
  isTighter,
  loadDataGuardLevel,
  loadHierarchy,
  makeUnifiedPolicy,
  maxVerdict,
  parseDataGuardLevel,
  parseMiniYaml,
  PolicyCompileError,
  rank,
} from "./dlp/policy/index.js"
export type {
  CompiledPolicy,
  CompileViolation,
  ConstitutionInvariant,
  DataGuardMatrix,
  FlowRequest,
  FlowVerdict,
  FlowVerdictResult,
  PolicyLevel,
  PolicyLevelName,
  ProvenanceMatrix,
  ToolRequest,
  ToolVerdictResult,
  UnifiedPolicy,
  UnifiedRequest,
  UnifiedVerdict,
} from "./dlp/policy/index.js"

export { createVault, detokenize, PII_DETECTORS, tokenize } from "./dlp/tokenize/index.js"
export type {
  PiiDetector,
  SessionVault,
  TokenizeMatch,
  TokenizeResult,
  VaultOptions,
} from "./dlp/tokenize/index.js"

export {
  canonicalize,
  emitAndPersist,
  emitVerdictEvent,
  GENESIS_HASH,
  LedgerIntegrityError,
  readLedger,
  recordHash,
  sha256Hex,
  spanHash,
  verifyChain,
  verifyLedgerFile,
} from "./dlp/attest/index.js"
export type { DlpVerdict, VerdictChainRecord, VerdictEventInput } from "./dlp/attest/index.js"

export {
  AI_LOOP_BOUNDARIES,
  defaultFlowPolicy,
  enforceFlow,
  FLOW_BOUNDARIES,
  resolveFlowVerdict,
  vendor,
} from "./dlp/flow/index.js"
export type {
  EnforceFlowOptions,
  FlowAction,
  FlowBoundary,
  FlowClassDecision,
  FlowEnforcementResult,
} from "./dlp/flow/index.js"

// ── Memory Firewall (Phase 3, F-074) — memory: central hash-chained + HMAC'd integrity ledger ──
// The signed-write ledger for the four memory surfaces (SEC-US-014). Chain
// integrity reuses the chains-ledger pattern; the HMAC leg authenticates each
// record under the per-repo key in .nomark/private/. Load-time verification +
// quarantine (SEC-US-015) consumes verifyMemory.
export {
  attestMemory,
  buildMemoryRecord,
  hmacSha256Hex,
  LEDGER_FILENAME as MEMORY_LEDGER_FILENAME,
  listSurfaceFiles,
  loadOrCreateMemoryKey,
  MEE_LEDGER_PATH,
  MemoryLedgerIntegrityError,
  memoryKeyPath,
  memoryLedgerPath,
  readMemoryKey,
  readMemoryLedger,
  recordBodyHash,
  recordMemoryWrite,
  SIGNED_SURFACES,
  verifyMemory,
  verifyMemoryChain,
} from "./memory/index.js"
export type {
  AttestOptions,
  MemoryLedgerRecord,
  MemorySurface,
  MemoryVerifyReport,
  MemoryWriteInput,
  SurfaceKind,
  SurfaceSpec,
  SurfaceVerifyResult,
} from "./memory/index.js"

export { scanMemoryEntries, scanMemoryEntry, scanMemoryFile } from "./memory-scan/index.js"
export type {
  MemoryEntry,
  MemoryScanEntryResult,
  MemoryScanOptions,
  MemoryScanSummary,
  MemoryScanVerdict,
} from "./memory-scan/index.js"

// ── Governance (patterns from storytold/craft-anything, MIT OR Apache-2.0) ──
// Declared effects with derived policy, an approval policy agents can only
// tighten, per-route grants checked against model-routes.json, and
// governance-file pins.
export {
  BUILTIN_EFFECTS,
  classifyToolEffects,
  commandEffects,
  mcpToolAnnotations,
  needsConsent,
  TOOL_FIELDS,
  toolCallContextFromInput,
} from "./governance/effects.js"
export type { DeclaredEffects, McpToolAnnotations, ToolEffect, ToolFields } from "./governance/effects.js"
export {
  ACTION_KINDS,
  ApprovalChangeRefused,
  callerFromEnv,
  decideToolCall,
  defaultDisposition,
  effectiveDisposition,
  EMPTY_APPROVAL_POLICY,
  kindsForEffects,
  parseApprovalPolicy,
  setApproval,
  toPermissionPromptReply,
} from "./governance/approvals.js"
export type {
  ActionKind,
  ApprovalContext,
  ApprovalDecision,
  ApprovalPolicy,
  Caller,
  Disposition,
  PermissionPromptReply,
} from "./governance/approvals.js"
export { checkRouteGrants, DECLARED_ROUTE_GRANTS, observeRouteGrants } from "./governance/grants.js"
export type { Given, GrantField, GrantFinding, ModelRoute, ModelRoutesFile, RouteGrants } from "./governance/grants.js"
export {
  checkPin,
  GOVERNANCE_FILE_NAMES,
  pinContent,
  pinnedBody,
  pinReport,
  pinsHold,
  readGovernanceFiles,
} from "./governance/pins.js"
export type { CopyGroup, GovernanceFile, NameReport, PinCheck, PinReport } from "./governance/pins.js"
export { runPreToolUseWithApprovals } from "./governance/pre-tool-use-approvals.js"
export type { ApprovalHookRunResult } from "./governance/pre-tool-use-approvals.js"
export type { RunPreToolUseWithApprovalsOptions } from "./governance/pre-tool-use-approvals.js"

// ── Autonomous defender (F-107): plan, gate, harden, retest, monitor ──
export * as defend from "./defend/index.js"
