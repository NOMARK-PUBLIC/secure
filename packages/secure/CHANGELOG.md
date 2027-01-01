# @nomark-ai/secure

## 0.2.1

### Patch Changes

- The README now says Apache-2.0 covers the whole package, including the
  bundled `patterns/` files, which matches package.json and REUSE.toml.
- The README's first command now names the published package. The old command
  named `nomark-secure`, which is the command inside the package and not a
  package on npm.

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
