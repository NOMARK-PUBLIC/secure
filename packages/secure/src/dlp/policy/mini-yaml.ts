// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Minimal YAML reader scoped to the data-guard.yaml shape.
//
// lazy: hand-rolled YAML subset (scalars + two-level nested maps + comments),
// ceiling: the fixed data-guard.yaml shape only — no sequences, anchors, multi-line
// scalars, or flow collections beyond `{}`. Upgrade trigger: the schema needs any
// of those, at which point add a real YAML dependency to the package manifest.
//
// A dedicated parser (vs. a dependency) keeps @nomark-ai/secure's core offline and
// dependency-free per the package manifest owned by SEC-US-008.

type YamlNode = Record<string, unknown>;

function coerceScalar(value: string): unknown {
  if (value === "{}") return {};
  if (/^-?\d+$/.test(value)) return Number(value);
  return value;
}

/** Parses the constrained YAML subset into a plain nested object. Throws on a
 * structurally malformed line. */
export function parseMiniYaml(text: string): unknown {
  const root: YamlNode = {};
  const stack: Array<{ indent: number; container: YamlNode }> = [{ indent: -1, container: root }];

  for (const rawLine of text.split(/\r?\n/)) {
    if (rawLine.trim() === "" || rawLine.trim().startsWith("#")) continue;
    const indent = rawLine.length - rawLine.trimStart().length;
    const content = rawLine.trim();

    let top = stack[stack.length - 1];
    while (stack.length > 1 && top !== undefined && indent <= top.indent) {
      stack.pop();
      top = stack[stack.length - 1];
    }
    const parent = top ? top.container : root;

    if (content.endsWith(":")) {
      const key = content.slice(0, -1).trim();
      const child: YamlNode = {};
      parent[key] = child;
      stack.push({ indent, container: child });
      continue;
    }

    const sep = content.indexOf(":");
    if (sep === -1) throw new Error(`mini-yaml: malformed line (no key/value): "${content}"`);
    const key = content.slice(0, sep).trim();
    const value = content.slice(sep + 1).trim();
    parent[key] = coerceScalar(value);
  }

  return root;
}
