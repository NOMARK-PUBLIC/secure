// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// What each agent route actually hands its agent, declared in one table and checked
// against the route's own arguments.
// Pattern adapted from storytold/craft-anything crates/ai/src/cli_agents/grants.rs
// (MIT OR Apache-2.0).
//
// Intent: a route in .nomark/config/model-routes.json cannot quietly give its agent more
// or less governance than DECLARED_ROUTE_GRANTS says, because checkRouteGrants compares
// the declaration with what observeRouteGrants reads from the route's argv.
// Failure Mode: a route with no row, a row with no route, or any field that disagrees
// is a finding. An unknown vendor is observed as not_yet for every field, never yes.
// Validation: pnpm --filter @nomark-ai/secure exec vitest run src/governance passes,
// including the check of DECLARED_ROUTE_GRANTS against the live routes file.
// Trust Boundary: the routes file is repository config; it is parsed, never executed.
// Evidence Contract: yes and no are Observed from argv against the vendor CLI references
// (Claude Code, Gemini CLI, Codex CLI, read 2026-11-23); not_yet names what no live run
// has confirmed.

export type Given = "yes" | "no" | { readonly not_yet: string };

export type GrantField = "prompt_delivered" | "approvals" | "tool_server";

export type RouteGrants = {
  readonly route: string;
  readonly vendor: string;
  readonly prompt_delivered: Given;
  readonly approvals: Given;
  readonly tool_server: Given;
};

export type ModelRoute = {
  readonly vendor?: string;
  readonly executable?: string | null;
  readonly args_template?: readonly string[];
};

export type ModelRoutesFile = {
  readonly routes?: Readonly<Record<string, ModelRoute>>;
  readonly alternates?: Readonly<Record<string, ModelRoute>>;
};

export type GrantFinding = {
  readonly route: string;
  readonly problem: "undeclared_route" | "declared_route_missing" | "grant_mismatch";
  readonly field?: GrantField;
  readonly declared?: Given;
  readonly observed?: Given;
};

const HEADLESS_APPROVALS_UNVERIFIED = "headless default approval behaviour not confirmed by a live run";

/** The declared grants for every agent route NOMARK ships. */
export const DECLARED_ROUTE_GRANTS: readonly RouteGrants[] = [
  { route: "routes.review", vendor: "claude", prompt_delivered: "yes", approvals: "no", tool_server: "no" },
  {
    route: "routes.enforce",
    vendor: "gemini",
    prompt_delivered: "yes",
    approvals: { not_yet: HEADLESS_APPROVALS_UNVERIFIED },
    tool_server: "no",
  },
  {
    route: "routes.redteam",
    vendor: "codex",
    prompt_delivered: "no",
    approvals: { not_yet: HEADLESS_APPROVALS_UNVERIFIED },
    tool_server: "no",
  },
  {
    route: "alternates.codex",
    vendor: "codex",
    prompt_delivered: "no",
    approvals: { not_yet: HEADLESS_APPROVALS_UNVERIFIED },
    tool_server: "no",
  },
];

const BYPASS_FLAGS: Readonly<Record<string, readonly string[]>> = {
  claude: ["--dangerously-skip-permissions"],
  codex: ["--dangerously-bypass-approvals-and-sandbox", "--yolo"],
  gemini: ["--yolo", "-y"],
};

function knownVendor(vendor: string): boolean {
  return Object.prototype.hasOwnProperty.call(BYPASS_FLAGS, vendor);
}

function flagValue(args: readonly string[], flag: string): string | undefined {
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] ?? "";
    if (arg === flag) return args[i + 1];
    if (arg.startsWith(`${flag}=`)) return arg.slice(flag.length + 1);
  }
  return undefined;
}

function promptDelivered(vendor: string, args: readonly string[]): Given {
  const at = args.indexOf("{prompt}");
  if (at < 0) return "no";
  const before = args[at - 1];
  if (vendor === "claude") return "yes";
  if (vendor === "gemini") return before === "-p" || before === "--prompt" ? "yes" : { not_yet: "positional prompt opens an interactive session in a TTY" };
  if (vendor === "codex") {
    if (before === "-p" || before === "--profile") return "no";
    return args[0] === "exec" || args[0] === "e" ? "yes" : "no";
  }
  return { not_yet: `unknown vendor ${vendor}` };
}

function approvals(vendor: string, args: readonly string[]): Given {
  if (knownVendor(vendor) && (BYPASS_FLAGS[vendor] ?? []).some((flag) => args.includes(flag))) return "no";
  if (vendor === "claude") {
    if (flagValue(args, "--permission-mode") === "bypassPermissions") return "no";
    if (flagValue(args, "--permission-prompt-tool") !== undefined) return "yes";
    return { not_yet: HEADLESS_APPROVALS_UNVERIFIED };
  }
  if (vendor === "gemini" && flagValue(args, "--approval-mode") === "yolo") return "no";
  if (vendor === "codex" && flagValue(args, "--ask-for-approval") === "never") return "no";
  return { not_yet: knownVendor(vendor) ? HEADLESS_APPROVALS_UNVERIFIED : `unknown vendor ${vendor}` };
}

function toolServer(vendor: string, args: readonly string[]): Given {
  if (vendor === "claude") return flagValue(args, "--mcp-config") !== undefined ? "yes" : "no";
  if (knownVendor(vendor)) return "no";
  return { not_yet: `unknown vendor ${vendor}` };
}

/** What a route's argv hands its agent. Script routes (no executable) are not agents and return null. */
export function observeRouteGrants(route: string, spec: ModelRoute): RouteGrants | null {
  if (!spec.executable) return null;
  const vendor = spec.vendor ?? spec.executable;
  const args = spec.args_template ?? [];
  return {
    route,
    vendor,
    prompt_delivered: promptDelivered(vendor, args),
    approvals: approvals(vendor, args),
    tool_server: toolServer(vendor, args),
  };
}

function same(a: Given, b: Given): boolean {
  if (typeof a === "string" || typeof b === "string") return a === b;
  return typeof a.not_yet === "string" && typeof b.not_yet === "string";
}

function entries(file: ModelRoutesFile): [string, ModelRoute][] {
  return [
    ...Object.entries(file.routes ?? {}).map(([name, spec]): [string, ModelRoute] => [`routes.${name}`, spec]),
    ...Object.entries(file.alternates ?? {}).map(([name, spec]): [string, ModelRoute] => [`alternates.${name}`, spec]),
  ];
}

/** Every disagreement between the declared table and what the routes file hands each agent. */
export function checkRouteGrants(
  file: ModelRoutesFile,
  declared: readonly RouteGrants[] = DECLARED_ROUTE_GRANTS,
): GrantFinding[] {
  const findings: GrantFinding[] = [];
  const observed = new Map<string, RouteGrants>();
  for (const [name, spec] of entries(file)) {
    const grants = observeRouteGrants(name, spec);
    if (grants) observed.set(name, grants);
  }
  const rows = new Map(declared.map((row) => [row.route, row]));
  for (const [name, seen] of observed) {
    const row = rows.get(name);
    if (!row) {
      findings.push({ route: name, problem: "undeclared_route" });
      continue;
    }
    for (const field of ["prompt_delivered", "approvals", "tool_server"] as const) {
      if (!same(row[field], seen[field])) {
        findings.push({ route: name, problem: "grant_mismatch", field, declared: row[field], observed: seen[field] });
      }
    }
  }
  for (const row of declared) {
    if (!observed.has(row.route)) findings.push({ route: row.route, problem: "declared_route_missing" });
  }
  return findings;
}
