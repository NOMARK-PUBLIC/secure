// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// @nomark-ai/secure — Data Guard constitutional policy hierarchy (F-074 SEC-US-009).
// Deep-import surface; the public barrel wiring (src/index.ts) is owned by SEC-US-008.

export { CONSTITUTION, CONSTITUTION_INVARIANTS } from "./constitution.js";
export { compilePolicy, PolicyCompileError } from "./compile.js";
export { FLOW_LATTICE, isFlowVerdict, isTighter, maxVerdict, rank } from "./lattice.js";
export { loadDataGuardLevel, parseDataGuardLevel } from "./load.js";
export { parseMiniYaml } from "./mini-yaml.js";
export { loadHierarchy } from "./hierarchy.js";
export { exportCedar, exportRego } from "./export/index.js";
export { evaluate, makeUnifiedPolicy } from "./engine.js";
export type {
  FlowRequest,
  FlowVerdictResult,
  ToolRequest,
  ToolVerdictResult,
  UnifiedPolicy,
  UnifiedRequest,
  UnifiedVerdict,
} from "./engine.js";
export type {
  CompiledPolicy,
  CompileViolation,
  ConstitutionInvariant,
  DataGuardMatrix,
  FlowVerdict,
  PolicyLevel,
  PolicyLevelName,
  ProvenanceMatrix,
} from "./types.js";
