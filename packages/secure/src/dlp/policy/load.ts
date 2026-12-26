// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Parse + validate one hierarchy level from the data-guard.yaml file shape.

import { readFileSync } from "node:fs";
import { isFlowVerdict } from "./lattice.js";
import { parseMiniYaml } from "./mini-yaml.js";
import type { DataGuardMatrix, PolicyLevel, PolicyLevelName } from "./types.js";

const LEVEL_NAMES: readonly PolicyLevelName[] = ["constitution", "cloud", "org", "repo", "session"];

function isLevelName(value: unknown): value is PolicyLevelName {
  return typeof value === "string" && (LEVEL_NAMES as readonly string[]).includes(value);
}

function validateMatrix(raw: unknown): DataGuardMatrix {
  if (typeof raw !== "object" || raw === null) {
    throw new Error('data-guard.yaml: "matrix" must be a boundary -> class -> verdict map');
  }
  const matrix: DataGuardMatrix = {};
  for (const [boundary, cells] of Object.entries(raw as Record<string, unknown>)) {
    if (typeof cells !== "object" || cells === null) {
      throw new Error(`data-guard.yaml: matrix["${boundary}"] must be a class -> verdict map`);
    }
    matrix[boundary] = {};
    for (const [cls, verdict] of Object.entries(cells as Record<string, unknown>)) {
      if (!isFlowVerdict(verdict)) {
        throw new Error(
          `data-guard.yaml: matrix["${boundary}"]["${cls}"] has an out-of-lattice verdict "${String(verdict)}" (allow|tokenize|redact|block)`,
        );
      }
      matrix[boundary][cls] = verdict;
    }
  }
  return matrix;
}

/** Parses + validates one data-guard.yaml level from its text. Throws on any
 * schema violation (unknown level, missing version, out-of-lattice verdict). */
export function parseDataGuardLevel(yamlText: string): PolicyLevel {
  const raw = parseMiniYaml(yamlText);
  if (typeof raw !== "object" || raw === null) {
    throw new Error("data-guard.yaml: expected a mapping at the top level");
  }
  const obj = raw as Record<string, unknown>;

  if (typeof obj.version !== "number") {
    throw new Error('data-guard.yaml: missing/invalid "version" (number required)');
  }
  if (!isLevelName(obj.level)) {
    throw new Error(
      `data-guard.yaml: invalid "level" — must be one of ${LEVEL_NAMES.join("|")}, got "${String(obj.level)}"`,
    );
  }
  if (obj.extends !== undefined && !isLevelName(obj.extends)) {
    throw new Error(`data-guard.yaml: invalid "extends" — must be one of ${LEVEL_NAMES.join("|")}`);
  }

  const level: PolicyLevel = {
    version: obj.version,
    level: obj.level,
    ...(obj.extends !== undefined ? { extends: obj.extends } : {}),
    matrix: validateMatrix(obj.matrix ?? {}),
  };
  return level;
}

/** Loads + parses one level from disk. */
export function loadDataGuardLevel(filePath: string): PolicyLevel {
  return parseDataGuardLevel(readFileSync(filePath, "utf8"));
}
