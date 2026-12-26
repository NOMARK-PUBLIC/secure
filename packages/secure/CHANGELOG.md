# @nomark-ai/secure

## 0.2.0

### Minor Changes

- 6bc7d8c: Initial release: the NOMARK security plane enforcement layer (F-073 Session Guard +
  F-078 Data Guard). Injection classifier with versioned pattern library, secrets
  egress redaction, tool-call policy engine (PreToolUse deny fail-closed), DLP
  classification with detector plugin contract, constitutional policy hierarchy
  (compiled immutable CHARTER base, tighten-only lattice, rego/cedar export),
  tokenization vault, retroactive `dlp scan`, content-free attestable verdict chain,
  and the `nomark-secure` CLI (`init|scan|redact|policy|doctor|dlp`). Core is
  Apache-2.0; offline-first, zero API keys required.
