// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Attacker indicators, loaded from the versioned data file (PRD FR-4).
//
// The data file holds facts read from a public attack tool's source: strings it
// sends, ports it binds, files it leaves. An operator can change every one of
// them, so a match is a lead and a miss proves nothing.

import indicatorsJson from "../../../patterns/defend/attacker-indicators.json"
import type { Severity } from "../types.js"

export type UaMatch = "prefix" | "contains" | "exact"

export type UaIndicator = {
  readonly id: string
  readonly match: UaMatch
  readonly value: string
  readonly direction: "inbound" | "egress"
  readonly severity: Severity
}

export type PersistenceThresholds = {
  readonly window_s: number
  readonly min_denials: number
  readonly min_requests_after: number
  readonly min_distinct_targets_after: number
  readonly denial_statuses: readonly number[]
}

export type BundleSweepThresholds = {
  readonly window_s: number
  readonly min_distinct_scripts: number
}

export type HostIndicators = {
  readonly server_port: number
  readonly proxy_port: number
  readonly ca_filename: string
  readonly data_paths: readonly string[]
  readonly proxy_env_names: readonly string[]
  readonly ca_env_names: readonly string[]
}

export type Indicators = {
  readonly version: number
  readonly user_agents: readonly UaIndicator[]
  readonly correlations: {
    readonly persistence_after_denial: PersistenceThresholds
    readonly bundle_sweep: BundleSweepThresholds
  }
  readonly host: HostIndicators
}

export function loadIndicators(): Indicators {
  return indicatorsJson as unknown as Indicators
}

/** The first indicator a User-Agent matches, or null. Case-sensitive: these are exact tool strings. */
export function matchUserAgent(ua: string, indicators: Indicators = loadIndicators()): UaIndicator | null {
  for (const ind of indicators.user_agents) {
    const hit =
      ind.match === "exact" ? ua === ind.value : ind.match === "prefix" ? ua.startsWith(ind.value) : ua.includes(ind.value)
    if (hit) return ind
  }
  return null
}
