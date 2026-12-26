// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import {
  ACTION_KINDS,
  ApprovalChangeRefused,
  EMPTY_APPROVAL_POLICY,
  decideToolCall,
  defaultDisposition,
  setApproval,
  type ApprovalContext,
  type ApprovalPolicy,
} from "../approvals.js";
import { classifyToolEffects, commandEffects, needsConsent } from "../effects.js";
import { runPreToolUseWithApprovals } from "../pre-tool-use-approvals.js";
import { isPrivateNetworkHost, reachesPrivateNetwork, segmentReachesPrivateNetwork } from "../private-network.js";

function context(policy: ApprovalPolicy = EMPTY_APPROVAL_POLICY, autoMode = true): ApprovalContext {
  return { policy, autoMode, workspaceRoot: "/work/project" };
}

describe("private-network destinations", () => {
  it.each([
    "http://127.0.0.1/",
    "http://127.255.1.2:8080/x",
    "http://10.0.0.5/",
    "http://172.16.0.1/",
    "http://172.31.255.255/",
    "http://192.168.1.1/",
    "http://169.254.169.254/latest/meta-data/",
    "http://100.64.0.1/",
    "http://100.127.255.255/",
    "http://0.0.0.0/",
    "http://[::1]/",
    "http://[::]/",
    "http://[fc00::1]/",
    "http://[fd12:3456::1]/",
    "http://[fe80::1]/",
    "http://[febf::1]/",
    "http://[::ffff:127.0.0.1]/",
    "http://[::ffff:a9fe:a9fe]/",
    "http://2130706433/",
    "http://0x7f000001/",
    "http://0177.0.0.1/",
    "http://0x7f.0.0.1/",
    "http://127.1/",
    "http://localhost:3000/",
    "http://LOCALHOST./",
    "http://api.localhost/",
    "http://metadata.google.internal/computeMetadata/v1/",
    "http://db.corp.internal/",
    "https://user@127.0.0.1/",
    "localhost:8080/health",
    "169.254.169.254",
    "::1",
  ])("flags %s", (target) => {
    expect(reachesPrivateNetwork(target)).toBe(true);
  });

  it.each([
    "https://example.com/",
    "https://8.8.8.8/",
    "http://172.32.0.1/",
    "http://172.15.255.255/",
    "http://100.128.0.1/",
    "http://11.0.0.1/",
    "http://169.255.0.1/",
    "http://192.169.0.1/",
    "http://[2606:4700::1111]/",
    "http://[::ffff:8.8.8.8]/",
    "https://localhost.example.com/",
    "https://internal.example.com/",
    "https://127.0.0.1.example.com/",
    "",
    "not a url at all",
  ])("does not flag %s", (target) => {
    expect(reachesPrivateNetwork(target)).toBe(false);
  });

  it("reads canonical hostnames, IPv6 in brackets", () => {
    expect(isPrivateNetworkHost("127.0.0.1")).toBe(true);
    expect(isPrivateNetworkHost("[::ffff:7f00:1]")).toBe(true);
    expect(isPrivateNetworkHost("example.com")).toBe(false);
  });

  it("reads URLs and host arguments in curl and wget segments", () => {
    expect(segmentReachesPrivateNetwork("curl -s http://169.254.169.254/latest/meta-data/")).toBe(true);
    expect(segmentReachesPrivateNetwork("curl -H 'Accept: x' localhost:8080")).toBe(true);
    expect(segmentReachesPrivateNetwork('wget -qO- "http://10.0.0.1/admin"')).toBe(true);
    expect(segmentReachesPrivateNetwork("curl --max-time 10 -m 5 https://example.com")).toBe(false);
    expect(segmentReachesPrivateNetwork("curl -o out.txt https://example.com/a")).toBe(false);
    expect(segmentReachesPrivateNetwork("echo http://127.0.0.1")).toBe(false);
  });
});

describe("reaches_private_network effect", () => {
  it("is derived from a WebFetch url", () => {
    expect([...classifyToolEffects({ toolName: "WebFetch", urls: ["http://169.254.169.254/"] })].sort()).toEqual([
      "accesses_network",
      "reaches_private_network",
    ]);
    expect([...classifyToolEffects({ toolName: "WebFetch", urls: ["https://example.com/"] })]).toEqual(["accesses_network"]);
    expect([...classifyToolEffects({ toolName: "WebFetch" })]).toEqual(["accesses_network"]);
  });

  it("is derived from each curl or wget segment of a command", () => {
    expect([...commandEffects("cd /tmp && curl http://0x7f000001:9000/")]).toContain("reaches_private_network");
    expect([...commandEffects("wget https://[::1]/")]).toContain("reaches_private_network");
    expect([...commandEffects("curl https://example.com | grep 127.0.0.1")]).not.toContain("reaches_private_network");
    expect([...commandEffects("curl https://example.com")]).not.toContain("reaches_private_network");
  });

  it("needs consent", () => {
    expect(needsConsent(new Set(["reaches_private_network"] as const))).toBe(true);
  });
});

describe("internal_network action kind", () => {
  it("asks by default and refuses in Auto mode", () => {
    expect(ACTION_KINDS).toContain("internal_network");
    expect(defaultDisposition("internal_network", false)).toBe("ask");
    expect(defaultDisposition("internal_network", true)).toBe("refuse");
  });

  it("decides a private WebFetch by the strictest kind", () => {
    const call = { toolName: "WebFetch", urls: ["http://169.254.169.254/"] };
    expect(decideToolCall(call, context(EMPTY_APPROVAL_POLICY, true))).toMatchObject({
      disposition: "refuse",
      kinds: ["web", "internal_network"],
    });
    expect(decideToolCall(call, context(EMPTY_APPROVAL_POLICY, false))).toMatchObject({ disposition: "ask" });
    expect(decideToolCall({ toolName: "WebFetch", urls: ["https://example.com"] }, context())).toMatchObject({
      disposition: "allow",
      kinds: ["web"],
    });
  });

  it("decides a curl to a private host", () => {
    expect(decideToolCall({ toolName: "Bash", command: "curl http://127.0.0.1:8080" }, context())).toMatchObject({
      disposition: "refuse",
      kinds: ["web", "internal_network", "commands"],
    });
  });

  it("lets an agent tighten but never loosen it", () => {
    expect(() => setApproval(EMPTY_APPROVAL_POLICY, "internal_network", "ask", "agent")).toThrow(ApprovalChangeRefused);
    expect(() => setApproval(EMPTY_APPROVAL_POLICY, "internal_network", "allow", "agent")).toThrow(ApprovalChangeRefused);
    const shut = setApproval(EMPTY_APPROVAL_POLICY, "internal_network", "refuse", "agent");
    expect(() => setApproval(shut, "internal_network", "default", "agent")).toThrow(ApprovalChangeRefused);
    const open = setApproval(EMPTY_APPROVAL_POLICY, "internal_network", "allow", "person");
    expect(decideToolCall({ toolName: "WebFetch", urls: ["http://localhost/"] }, context(open))).toMatchObject({
      disposition: "allow",
    });
  });

  it("reads the url from a PreToolUse payload", () => {
    const payload = JSON.stringify({ tool_name: "WebFetch", tool_input: { url: "http://metadata.google.internal/" } });
    const result = runPreToolUseWithApprovals(payload, { approvals: context(), settingsDenyList: [], policy: { version: 1, rules: [] } });
    expect(result.exitCode).toBe(2);
    expect(result.stderr).toContain("internal_network");
  });
});
