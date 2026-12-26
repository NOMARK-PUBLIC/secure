// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Declared tool effects; consent need and MCP annotations are derived from them.
// Pattern adapted from storytold/craft-anything crates/engine/src/tool.rs (MIT OR Apache-2.0).
//
// Intent: every tool call resolves to a set of effects, and policy (consent, MCP hints,
// approval kinds) is computed from that set, never configured tool by tool.
// Failure Mode: fails closed. A tool with no declaration, built-in or supplied, carries
// "undeclared", which needs consent.
// Validation: pnpm --filter @nomark-ai/secure exec vitest run src/governance passes.
// Trust Boundary: the Bash command text is agent-supplied. The classifier is defence in
// depth, not a shell parser: it reads each segment for known verbs and can miss obfuscation.
// A tool's urls, and the URLs and hosts a curl or wget segment names, are checked for a
// private-network destination (reaches_private_network); other verbs' destinations are not.
// Extension Point: a new tool's effects go in BUILTIN_EFFECTS or the caller's declarations;
// a built-in that takes a path, URL or command also gets its input keys in TOOL_FIELDS.

import type { ToolCallContext } from "../policy/types.js";
import { reachesPrivateNetwork, segmentReachesPrivateNetwork } from "./private-network.js";

export type ToolEffect =
  | "reads_files"
  | "writes_files"
  | "launches_process"
  | "accesses_network"
  | "reaches_private_network"
  | "publishes"
  | "deletes_files"
  | "changes_system"
  | "runs_foreign_code"
  | "delegates"
  | "undeclared";

export type DeclaredEffects = Readonly<Record<string, readonly ToolEffect[]>>;

export type McpToolAnnotations = {
  readonly readOnlyHint: boolean;
  readonly destructiveHint: boolean;
  readonly idempotentHint: boolean;
  readonly openWorldHint: boolean;
};

export const BUILTIN_EFFECTS: DeclaredEffects = {
  Read: ["reads_files"],
  Glob: ["reads_files"],
  Grep: ["reads_files"],
  LS: ["reads_files"],
  NotebookRead: ["reads_files"],
  Write: ["writes_files"],
  Edit: ["writes_files"],
  MultiEdit: ["writes_files"],
  NotebookEdit: ["writes_files"],
  WebFetch: ["accesses_network"],
  WebSearch: ["accesses_network"],
  Agent: ["delegates"],
  Task: ["delegates"],
  TodoWrite: [],
  TaskCreate: [],
  TaskUpdate: [],
  TaskGet: [],
  TaskList: [],
  ExitPlanMode: [],
  AskUserQuestion: [],
};

export type ToolFields = {
  readonly paths?: readonly string[];
  readonly urls?: readonly string[];
  readonly commands?: readonly string[];
};

// Pattern adapted from humanlayer/agentlayer packages/agentlayer-core/src/tools (MIT).
export const TOOL_FIELDS: Readonly<Record<string, ToolFields>> = {
  Bash: { commands: ["command"] },
  Read: { paths: ["file_path"] },
  Glob: { paths: ["path"] },
  Grep: { paths: ["path"] },
  LS: { paths: ["path"] },
  NotebookRead: { paths: ["notebook_path"] },
  Write: { paths: ["file_path"] },
  Edit: { paths: ["file_path"] },
  MultiEdit: { paths: ["file_path"] },
  NotebookEdit: { paths: ["notebook_path"] },
  WebFetch: { urls: ["url"] },
  WebSearch: {},
};

const UNDECLARED_FIELDS: ToolFields = {
  paths: ["file_path", "path", "notebook_path"],
  urls: ["url"],
  commands: ["command"],
};

function stringsAt(input: Readonly<Record<string, unknown>>, keys: readonly string[] = []): string[] {
  return keys.flatMap((key) => {
    const value = input[key];
    return typeof value === "string" && value.length > 0 ? [value] : [];
  });
}

/** The call context of a tool's raw input: every declared path, URL and command key, read by TOOL_FIELDS. */
export function toolCallContextFromInput(toolName: string, input: Readonly<Record<string, unknown>> = {}): ToolCallContext {
  const fields = (Object.prototype.hasOwnProperty.call(TOOL_FIELDS, toolName) ? TOOL_FIELDS[toolName] : undefined) ?? UNDECLARED_FIELDS;
  const filePaths = stringsAt(input, fields.paths);
  return {
    toolName,
    command: stringsAt(input, fields.commands)[0],
    filePath: filePaths[0],
    filePaths,
    urls: stringsAt(input, fields.urls),
  };
}

type CommandRule = { readonly effect: ToolEffect; readonly pattern: RegExp };

const COMMAND_RULES: readonly CommandRule[] = [
  { effect: "accesses_network", pattern: /^(?:curl|wget|ssh|scp|sftp|ftp|nc|telnet)\b/ },
  { effect: "accesses_network", pattern: /^git(?:\s+-[Cc]\s+\S+|\s+--\S+)*\s+(?:clone|fetch|pull|push|ls-remote|submodule)\b/ },
  { effect: "accesses_network", pattern: /^gh\b/ },
  { effect: "accesses_network", pattern: /^(?:npm|pnpm|yarn|bun)\s+(?:install|i|ci|add|publish|update|up)\b/ },
  { effect: "accesses_network", pattern: /^(?:pip3?|uv|poetry|cargo|go)\s+(?:install|add|get|publish)\b/ },
  { effect: "accesses_network", pattern: /^(?:npx|pnpx|bunx|uvx)\b/ },
  { effect: "accesses_network", pattern: /^docker\s+(?:pull|push|login)\b/ },
  { effect: "publishes", pattern: /^git(?:\s+-[Cc]\s+\S+|\s+--\S+)*\s+push\b/ },
  { effect: "publishes", pattern: /^(?:npm|pnpm|yarn|cargo)\s+publish\b/ },
  { effect: "publishes", pattern: /^gh\s+(?:pr|release|issue|repo|workflow|secret|variable)\s+(?:create|merge|close|edit|delete|run|set|comment|review)\b/ },
  { effect: "publishes", pattern: /^gh\s+api\b.*(?:-X|--method)\s*(?:POST|PUT|PATCH|DELETE)\b/i },
  { effect: "publishes", pattern: /^gh\s+api\b.*\s(?:-f|-F|--field|--raw-field)\s/ },
  { effect: "publishes", pattern: /^docker\s+push\b/ },
  { effect: "publishes", pattern: /^(?:twine\s+upload|vercel\b.*--prod|railway\s+up|supabase\s+db\s+push|terraform\s+apply)\b/ },
  { effect: "deletes_files", pattern: /^(?:rm|rmdir|unlink|shred)\b/ },
  { effect: "deletes_files", pattern: /^git(?:\s+-[Cc]\s+\S+|\s+--\S+)*\s+(?:clean|rm)\b/ },
  { effect: "deletes_files", pattern: /^git(?:\s+-[Cc]\s+\S+|\s+--\S+)*\s+branch\b.*\s(?:-[dD]|--delete)\b/ },
  { effect: "deletes_files", pattern: /^find\b.*\s-delete\b/ },
  { effect: "changes_system", pattern: /^(?:sudo|su|doas|systemctl|launchctl|crontab|chown|chgrp|mount|umount|sysctl)\b/ },
  { effect: "changes_system", pattern: /^(?:apt|apt-get|yum|dnf|brew|snap|port)\s+(?:install|remove|upgrade|uninstall)\b/ },
  { effect: "changes_system", pattern: /^git(?:\s+-[Cc]\s+\S+|\s+--\S+)*\s+config\b.*--(?:global|system)\b/ },
  { effect: "changes_system", pattern: /^defaults\s+write\b/ },
  { effect: "runs_foreign_code", pattern: /^(?:npm|yarn|bun)\s+(?:install|i|ci|add)\b(?!.*--ignore-scripts)/ },
  { effect: "runs_foreign_code", pattern: /^pnpm\s+(?:install|i|add)\b(?!.*--ignore-scripts)/ },
  { effect: "runs_foreign_code", pattern: /^(?:pip3?|uv\s+pip)\s+install\b/ },
  { effect: "runs_foreign_code", pattern: /^(?:npx|pnpx|bunx|uvx)\b/ },
  { effect: "runs_foreign_code", pattern: /^docker\s+run\b/ },
  { effect: "runs_foreign_code", pattern: /^(?:sh|bash|zsh)\s+<\(/ },
];

const SYSTEM_PATH = /(?:^|[\s"'=])(?:\/etc|\/usr|\/bin|\/sbin|\/System|\/Library|~\/\.ssh|~\/\.aws|\$HOME\/\.ssh)\b/;

const SEGMENT_PREFIX = /^(?:\w+=\S*|env|command|exec|time|nohup|builtin)\s+/;

function stripPrefixes(segment: string): string {
  let current = segment.trim();
  for (let next = current.replace(SEGMENT_PREFIX, ""); next !== current; next = current.replace(SEGMENT_PREFIX, "")) {
    current = next;
  }
  return current;
}

function commandSegments(command: string): string[] {
  return command
    .split(/\|\||&&|[;\n|&]/)
    .map(stripPrefixes)
    .filter((segment) => segment.length > 0);
}

/** Effects of one Bash command: always a process, plus whatever each segment's verb implies. */
export function commandEffects(command: string): ReadonlySet<ToolEffect> {
  const effects = new Set<ToolEffect>(["launches_process"]);
  const segments = commandSegments(command);
  for (const segment of segments) {
    for (const rule of COMMAND_RULES) {
      if (rule.pattern.test(segment)) effects.add(rule.effect);
    }
    if (segmentReachesPrivateNetwork(segment)) effects.add("reaches_private_network");
  }
  if (/\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?|node)\b/.test(command)) {
    effects.add("runs_foreign_code");
  }
  if (SYSTEM_PATH.test(command) && />{1,2}|\btee\b|\bcp\b|\bmv\b|\bln\b|\bchmod\b|\bsed\s+-i\b/.test(command)) {
    effects.add("changes_system");
  }
  return effects;
}

/** The effects of a tool call. Unknown tools are "undeclared" unless the caller declares them. */
export function classifyToolEffects(ctx: ToolCallContext, declared: DeclaredEffects = {}): ReadonlySet<ToolEffect> {
  if (ctx.toolName === "Bash") return commandEffects(ctx.command ?? "");
  const own = Object.prototype.hasOwnProperty.call(declared, ctx.toolName) ? declared[ctx.toolName] : undefined;
  const builtin = Object.prototype.hasOwnProperty.call(BUILTIN_EFFECTS, ctx.toolName) ? BUILTIN_EFFECTS[ctx.toolName] : undefined;
  const effects = new Set<ToolEffect>(own ?? builtin ?? ["undeclared"]);
  if ((ctx.urls ?? []).some(reachesPrivateNetwork)) effects.add("reaches_private_network");
  return effects;
}

/** Effects that need a person's consent before they run. */
export function needsConsent(effects: ReadonlySet<ToolEffect>): boolean {
  return ["publishes", "deletes_files", "changes_system", "runs_foreign_code", "reaches_private_network", "undeclared"].some((e) =>
    effects.has(e as ToolEffect),
  );
}

/** MCP tool annotations derived from effects, so no tool's hints are set by hand. */
export function mcpToolAnnotations(effects: ReadonlySet<ToolEffect>): McpToolAnnotations {
  const readOnly = [...effects].every((effect) => effect === "reads_files");
  return {
    readOnlyHint: readOnly,
    destructiveHint: ["deletes_files", "changes_system", "runs_foreign_code", "publishes", "undeclared"].some((e) =>
      effects.has(e as ToolEffect),
    ),
    idempotentHint: readOnly,
    openWorldHint: effects.has("accesses_network") || effects.has("publishes") || effects.has("undeclared"),
  };
}
