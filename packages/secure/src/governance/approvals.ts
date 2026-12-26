// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Approval policy by action kind: allow, ask or refuse, where an agent may only tighten.
// Pattern adapted from storytold/craft-anything project_tools.rs and docs/claude-code.md
// (MIT OR Apache-2.0).
//
// Intent: decide each agent action by the kinds of effect it has, under a policy the
// person sets; an agent caller can make a kind stricter and never looser.
// Failure Mode: fails closed. "ask" never runs without an answer: in a hook it hands the
// call to Claude Code's own permission prompt, and in a permission-prompt reply, which has
// no prompt of its own, it denies and says approval is required. An agent's loosening
// change throws ApprovalChangeRefused and leaves the policy as it was.
// Validation: pnpm --filter @nomark-ai/secure exec vitest run src/governance passes.
// Trust Boundary: workspace containment resolves symlinks on the nearest existing ancestor,
// so a link to an outside directory is outside. The caller identity comes from callerFromEnv. A process started by an
// agent inherits CLAUDECODE=1 (set by Claude Code) or NOMARK_AGENT=1, so the agent cannot
// pose as the person through a CLI it runs. This raises the bar; it is not a sandbox.
// Invariants: loosening is judged with Auto mode on and off, so a later mode switch never
// hands back what an agent tightened. The strictest kind decides a call.
// Extension Point: a new kind goes in ACTION_KINDS, both default tables and kindsForEffects.

import { realpathSync } from "node:fs";
import * as path from "node:path";
import type { ToolCallContext } from "../policy/types.js";
import { classifyToolEffects, type DeclaredEffects, type ToolEffect } from "./effects.js";

export type ActionKind =
  | "web"
  | "internal_network"
  | "commands"
  | "outside_files"
  | "publish"
  | "deletes"
  | "system"
  | "foreign_code"
  | "delegation"
  | "undeclared_tools";

export type Disposition = "allow" | "ask" | "refuse";

export type Caller = "person" | "agent";

export type ApprovalPolicy = {
  readonly version: 1;
  readonly chosen: Readonly<Partial<Record<ActionKind, Disposition>>>;
};

export type ApprovalContext = {
  readonly policy: ApprovalPolicy;
  readonly autoMode: boolean;
  readonly workspaceRoot: string;
  readonly declared?: DeclaredEffects;
  readonly protectedPaths?: readonly string[];
};

export type ApprovalDecision = {
  readonly disposition: Disposition;
  readonly kinds: readonly ActionKind[];
  readonly effects: readonly ToolEffect[];
  readonly reason: string;
};

export type PermissionPromptReply =
  | { readonly behavior: "allow"; readonly updatedInput: Readonly<Record<string, unknown>> }
  | { readonly behavior: "deny"; readonly message: string };

export const ACTION_KINDS: readonly ActionKind[] = [
  "web",
  "internal_network",
  "commands",
  "outside_files",
  "publish",
  "deletes",
  "system",
  "foreign_code",
  "delegation",
  "undeclared_tools",
];

const AUTO_ON: Readonly<Record<ActionKind, Disposition>> = {
  web: "allow",
  internal_network: "refuse",
  commands: "allow",
  outside_files: "ask",
  publish: "ask",
  deletes: "ask",
  system: "ask",
  foreign_code: "ask",
  delegation: "allow",
  undeclared_tools: "ask",
};

const AUTO_OFF: Readonly<Record<ActionKind, Disposition>> = {
  web: "ask",
  internal_network: "ask",
  commands: "ask",
  outside_files: "ask",
  publish: "ask",
  deletes: "ask",
  system: "ask",
  foreign_code: "ask",
  delegation: "ask",
  undeclared_tools: "ask",
};

const DISPOSITIONS: readonly Disposition[] = ["allow", "ask", "refuse"];

const STRICTNESS: Readonly<Record<Disposition, number>> = { allow: 0, ask: 1, refuse: 2 };

function isDisposition(value: unknown): value is Disposition {
  return typeof value === "string" && DISPOSITIONS.includes(value as Disposition);
}

export const EMPTY_APPROVAL_POLICY: ApprovalPolicy = { version: 1, chosen: {} };

export class ApprovalChangeRefused extends Error {
  readonly kind: ActionKind;

  constructor(kind: ActionKind) {
    super(`An agent can't loosen what "${kind}" gets. Ask the owner to change it.`);
    this.name = "ApprovalChangeRefused";
    this.kind = kind;
  }
}

/** The disposition a kind gets when the policy has not chosen one. */
export function defaultDisposition(kind: ActionKind, autoMode: boolean): Disposition {
  return (autoMode ? AUTO_ON : AUTO_OFF)[kind];
}

/** What a kind gets now: the person's choice, else the mode's default. */
export function effectiveDisposition(policy: ApprovalPolicy, kind: ActionKind, autoMode: boolean): Disposition {
  return policy.chosen[kind] ?? defaultDisposition(kind, autoMode);
}

/** Who is calling: an agent when the process descends from one, else the person. */
export function callerFromEnv(env: Readonly<Record<string, string | undefined>> = process.env): Caller {
  return env.NOMARK_AGENT === "1" || env.CLAUDECODE === "1" ? "agent" : "person";
}

/**
 * Sets one kind to a disposition, or back to the mode default with "default".
 * An agent's change is refused when it would loosen the kind with Auto mode on or off.
 */
export function setApproval(
  policy: ApprovalPolicy,
  kind: ActionKind,
  next: Disposition | "default",
  caller: Caller,
): ApprovalPolicy {
  if (!ACTION_KINDS.includes(kind)) throw new TypeError(`unknown action kind: ${String(kind)}`);
  if (next !== "default" && !isDisposition(next)) throw new TypeError(`unknown disposition: ${String(next)}`);
  if (caller === "agent") {
    const looser = [true, false].some((auto) => {
      const after = next === "default" ? defaultDisposition(kind, auto) : next;
      return STRICTNESS[after] < STRICTNESS[effectiveDisposition(policy, kind, auto)];
    });
    if (looser) throw new ApprovalChangeRefused(kind);
  }
  const chosen = { ...policy.chosen };
  if (next === "default") delete chosen[kind];
  else chosen[kind] = next;
  return { version: 1, chosen };
}

/** Parses a stored policy, rejecting unknown kinds and dispositions rather than ignoring them. */
export function parseApprovalPolicy(raw: unknown): ApprovalPolicy {
  if (raw === null || typeof raw !== "object") throw new TypeError("approval policy must be an object");
  const value = raw as { version?: unknown; chosen?: unknown };
  if (value.version !== 1) throw new TypeError("approval policy version must be 1");
  if (value.chosen === null || typeof value.chosen !== "object" || Array.isArray(value.chosen)) {
    throw new TypeError("approval policy chosen must be an object");
  }
  const chosen: Partial<Record<ActionKind, Disposition>> = {};
  for (const [kind, disposition] of Object.entries(value.chosen)) {
    if (!ACTION_KINDS.includes(kind as ActionKind)) throw new TypeError(`unknown action kind: ${kind}`);
    if (!isDisposition(disposition)) {
      throw new TypeError(`unknown disposition for ${kind}: ${String(disposition)}`);
    }
    chosen[kind as ActionKind] = disposition as Disposition;
  }
  return { version: 1, chosen };
}

function realNearest(target: string): string {
  const pending: string[] = [];
  let current = path.resolve(target);
  for (;;) {
    try {
      return path.join(realpathSync(current), ...pending.reverse());
    } catch {
      const parent = path.dirname(current);
      if (parent === current) return path.resolve(target);
      pending.push(path.basename(current));
      current = parent;
    }
  }
}

function lexicallyInside(root: string, target: string): boolean {
  const relative = path.relative(root, target);
  return relative === "" || (!relative.startsWith("..") && !path.isAbsolute(relative));
}

function inside(root: string, target: string): boolean {
  const lexicalRoot = path.resolve(root);
  const lexicalTarget = path.resolve(root, target);
  return lexicallyInside(lexicalRoot, lexicalTarget) && lexicallyInside(realNearest(lexicalRoot), realNearest(lexicalTarget));
}

function pathsOf(ctx: ToolCallContext): readonly string[] {
  return [...new Set([...(ctx.filePaths ?? []), ...(ctx.filePath ? [ctx.filePath] : [])])];
}

// A path reaches a protected path when it is that path or a directory holding it (a Grep/Glob/LS root).
function touchesProtected(ctx: ToolCallContext, root: string, protectedPaths: readonly string[]): boolean {
  const resolved = protectedPaths.flatMap((p) => [path.resolve(root, p), realNearest(path.resolve(root, p))]);
  for (const filePath of pathsOf(ctx)) {
    const target = path.resolve(root, filePath);
    const targets = [target, realNearest(target)];
    if (resolved.some((p) => targets.some((t) => lexicallyInside(t, p)))) return true;
  }
  const command = ctx.command ?? "";
  return protectedPaths.some((p) => command.includes(p) || command.includes(path.basename(p)));
}

/** The action kinds a call's effects fall under. Reads, and writes to a known path inside the workspace, fall under none. */
export function kindsForEffects(
  effects: ReadonlySet<ToolEffect>,
  ctx: ToolCallContext,
  workspaceRoot: string,
  protectedPaths: readonly string[] = [],
): ActionKind[] {
  const kinds = new Set<ActionKind>();
  if (effects.has("accesses_network")) kinds.add("web");
  if (effects.has("reaches_private_network")) kinds.add("internal_network");
  if (effects.has("launches_process")) kinds.add("commands");
  const paths = pathsOf(ctx);
  if (effects.has("writes_files") && (paths.length === 0 || paths.some((p) => !inside(workspaceRoot, p)))) {
    kinds.add("outside_files");
  }
  if (effects.has("publishes")) kinds.add("publish");
  if (effects.has("deletes_files")) kinds.add("deletes");
  if (effects.has("changes_system")) kinds.add("system");
  if (effects.has("runs_foreign_code")) kinds.add("foreign_code");
  if (effects.has("delegates")) kinds.add("delegation");
  if (effects.has("undeclared")) kinds.add("undeclared_tools");
  if (protectedPaths.length > 0 && touchesProtected(ctx, workspaceRoot, protectedPaths)) kinds.add("system");
  return ACTION_KINDS.filter((kind) => kinds.has(kind));
}

/** Decides one tool call: the strictest disposition among its kinds; no kind means allow. */
export function decideToolCall(ctx: ToolCallContext, context: ApprovalContext): ApprovalDecision {
  const effects = classifyToolEffects(ctx, context.declared);
  const kinds = kindsForEffects(effects, ctx, context.workspaceRoot, context.protectedPaths);
  let disposition: Disposition = "allow";
  for (const kind of kinds) {
    const next = effectiveDisposition(context.policy, kind, context.autoMode);
    if (STRICTNESS[next] > STRICTNESS[disposition]) disposition = next;
  }
  const deciding = kinds.filter((kind) => effectiveDisposition(context.policy, kind, context.autoMode) === disposition);
  const reason =
    kinds.length === 0
      ? "no approval kind applies"
      : `${disposition} for ${deciding.join(", ")}${context.autoMode ? " (Auto mode)" : ""}`;
  return { disposition, kinds, effects: [...effects].sort(), reason };
}

/**
 * The reply a Claude Code --permission-prompt-tool returns. That tool has no prompt to
 * show, so ask denies too, saying the owner's approval is required; refuse denies.
 */
export function toPermissionPromptReply(
  decision: ApprovalDecision,
  toolInput: Readonly<Record<string, unknown>>,
): PermissionPromptReply {
  if (decision.disposition === "allow") return { behavior: "allow", updatedInput: toolInput };
  if (decision.disposition === "ask") {
    return {
      behavior: "deny",
      message: `Approval required (${decision.reason}). This permission tool cannot prompt the owner, so the call is denied; ask the owner to approve it, then try again.`,
    };
  }
  return { behavior: "deny", message: `Refused by project policy (${decision.reason}).` };
}
