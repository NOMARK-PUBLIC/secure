// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
/**
 * F-073 SEC-US-003 — secrets egress detector suite.
 *
 * Each detector is a labelled regex over outbound text. The governance-capture
 * SECRET_PATTERNS floor (AWS key, AWS secret, GitHub token, PEM private key,
 * JWT, generic secret assignment, Slack token, Stripe key) is preserved here as
 * a strict subset — this suite widens it, it never narrows it.
 *
 * Ordering matters: more specific detectors precede generic ones so that on an
 * overlapping match the specific label wins (the redact engine resolves ties by
 * earliest start, then longest span, then list order).
 */

export type Detector = {
  /** stable, snake_case detector id — surfaces in the [REDACTED:<id>] token */
  readonly id: string;
  /** global-flagged regex; the engine re-compiles with /g defensively */
  readonly pattern: RegExp;
  /** optional post-match guard to suppress low-entropy false positives */
  readonly validate?: (match: string) => boolean;
};

const hasLetterAndDigit = (m: string): boolean => /[A-Za-z]/.test(m) && /[0-9]/.test(m);

export const DETECTORS: readonly Detector[] = [
  // --- PEM blocks (whole block, BEGIN..END) ---
  {
    id: 'private_key',
    pattern: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----/g,
  },
  // --- connection strings with embedded credentials (user:pass@host) ---
  {
    id: 'connection_string',
    pattern: /(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps):\/\/[^:@\s/]+:[^@\s/]+@[^\s]+/gi,
  },
  // --- JWTs (covers Supabase anon/service_role keys) ---
  {
    id: 'jwt',
    pattern: /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,
  },
  // --- provider key shapes ---
  { id: 'aws_access_key', pattern: /AKIA[0-9A-Z]{16}/g },
  {
    id: 'aws_secret_key',
    pattern: /(?:aws_secret_access_key|aws_secret|secret_key|secretkey)\s*[=:]\s*["']?[A-Za-z0-9/+=]{40}/gi,
  },
  { id: 'github_fine_grained_pat', pattern: /github_pat_[0-9A-Za-z_]{22,}/g },
  { id: 'github_token', pattern: /(?:ghp|gho|ghs|ghr|ghu)_[0-9A-Za-z_]{36,}/g },
  { id: 'anthropic_key', pattern: /sk-ant-[0-9A-Za-z_-]{20,}/g },
  { id: 'openai_project_key', pattern: /sk-proj-[0-9A-Za-z_-]{20,}/g },
  { id: 'openai_key', pattern: /sk-(?!ant-)(?!proj-)[0-9A-Za-z_-]{20,}/g },
  { id: 'google_api_key', pattern: /AIza[0-9A-Za-z_-]{35}/g },
  { id: 'azure_storage_key', pattern: /AccountKey=[A-Za-z0-9+/]{80,}={0,2}/g },
  { id: 'slack_token', pattern: /xox[bprsa]-[0-9]{10,}-[0-9A-Za-z-]+/g },
  { id: 'stripe_key', pattern: /(?:sk|pk|rk)_(?:live|test)_[0-9A-Za-z]{16,}/g },
  // --- context-cued generic secrets ---
  {
    id: 'generic_secret',
    pattern: /(?:password|passwd|secret|token|api[_-]?key|apikey|auth[_-]?token|access[_-]?token|client[_-]?secret|bearer)\s*[=:]\s*["'][^"']{8,}["']/gi,
  },
  {
    id: 'generic_secret_unquoted',
    pattern: /(?:password|passwd|secret|token|api[_-]?key|apikey|auth[_-]?token|access[_-]?token|client[_-]?secret)\s*[=:]\s*[A-Za-z0-9+/_=-]{16,}/gi,
    validate: hasLetterAndDigit,
  },
];
