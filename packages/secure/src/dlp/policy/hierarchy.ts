// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Loads the on-disk level files and prepends the in-package constitution base.
// Standalone: reads whichever of cloud/org/repo/session yaml files exist under
// the policy dir; the constitution always ships in-package.

import { existsSync } from "node:fs";
import { join } from "node:path";
import { CONSTITUTION } from "./constitution.js";
import { loadDataGuardLevel } from "./load.js";
import type { PolicyLevel, PolicyLevelName } from "./types.js";

const DISK_LEVELS: readonly PolicyLevelName[] = ["cloud", "org", "repo", "session"];

/** Filename for a level's data-guard file, e.g. `data-guard.repo.yaml`. The
 * single-file default `data-guard.yaml` is treated as the repo level. */
function levelFiles(dir: string, level: PolicyLevelName): string[] {
  const candidates = [join(dir, `data-guard.${level}.yaml`)];
  if (level === "repo") candidates.push(join(dir, "data-guard.yaml"));
  return candidates;
}

/**
 * Builds the full hierarchy: the in-package constitution plus every level file
 * present under `policyDir`. Missing level files are simply absent (a level is
 * optional); the constitution is never optional.
 */
export function loadHierarchy(policyDir: string): PolicyLevel[] {
  const levels: PolicyLevel[] = [CONSTITUTION];
  for (const level of DISK_LEVELS) {
    for (const file of levelFiles(policyDir, level)) {
      if (existsSync(file)) {
        levels.push(loadDataGuardLevel(file));
        break;
      }
    }
  }
  return levels;
}
