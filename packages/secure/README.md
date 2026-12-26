# @nomark-ai/secure

NOMARK Secure — the NOMARK security plane. Injection classification, secrets
egress redaction, tool-call policy, and hook adapters for the Claude Code
harness, plus a standalone zero-harness CLI (`init|scan|redact|policy|doctor|defend`).

```sh
npx nomark-secure doctor
```

## Surfaces

- `classify` — MCP/tool-output injection classification with quarantine records
- `redact` — secrets egress redaction engine and security-event emission
- `policy` — tool-call policy evaluation (`.nomark/policy` + settings deny lists)
- `dlp` — data-classes detection, flow enforcement, tokenization, attested verdict chain
- `memory` / `memory-scan` — memory attestation ledger and poisoning scans
- `adapters/claude-code` — PreToolUse / PostToolUse hook adapters
- `defend` — the autonomous defender: list, assess, harden, retest, rotate, monitor

## Defender

`nomark-secure defend` runs the loop of an autonomous penetration agent with the
verb inverted. Nothing but a deterministic planner creates work. Each worker
does one thing. A weakness closes only when a fresh run of the check that found
it no longer finds it. Nothing in the loop calls a model or the network.

```sh
nomark-secure defend run                 # list and assess; plan only, changes nothing
nomark-secure defend run --apply         # also tighten file modes, then retest
nomark-secure defend run --advisories audit.json   # add a `pnpm audit --json` file; writes a patch plan
nomark-secure defend status              # what the last run left open
nomark-secure defend approve <intent-id> # owner only: let one waiting intent run once
nomark-secure defend deny <intent-id>    # owner only: refuse one waiting intent
nomark-secure defend verify              # check the decision ledger; --recover sets a broken one aside (owner only)
nomark-secure defend rotate memory-key   # owner only: rotate the memory-integrity key
nomark-secure defend rotate memory-key --exposure   # the key may have leaked
nomark-secure defend rotate memory-key --resume     # finish an interrupted rotation
nomark-secure defend monitor access.log  # attack-agent behaviour in your own access logs
nomark-secure defend triage              # signs of an attack agent running on this host
```

What runs without you, and what does not:

| Action | Disposition |
| --- | --- |
| List the estate, run checks, retest | always runs; writes only `.nomark/private/defend/` |
| Tighten file modes to `0600` / `0700` inside the estate | runs only with `--apply` |
| Rotate the memory-integrity key | always asks; needs `defend approve` from a person at a terminal, then `--apply`; never for a key git tracks |
| Rotate an external credential, edit a manifest, change an ignore file | never run; reported for the owner |

These dispositions are fixed in code. No policy file or flag loosens them.

An approval is bound to one intent and is used once. `defend deny` refuses the
one waiting intent and ends any approval given for it. It is not a standing
refusal: while the weakness remains, a later run asks again. Once you approve,
`run` and `status` show the intent as approved and waiting for `--apply`.

A key that git tracks is treated as leaked. The loop never plans a scheduled
rotation for it, because that would sign the ledger again under a key others
may hold and keep a copy of it. It tells you to remove the key from git and
run `defend rotate memory-key --exposure`.

Checks: key hygiene (file and directory modes, a root `.env` readable by
group or others, links, age, keys tracked or not ignored by git),
memory-ledger integrity (chain, missing key, rollback against the last clean
run, environment overrides, an unfinished rotation), secret exposure in
tracked files, and supplied dependency advisories.

A check that could not look says so, rule by rule. A directory that is a link
or cannot be listed, a tracked file that is missing, linked or not a regular
file in the working tree, a file too large to read, a git command that did
not answer or a scan that hit its limit leaves the affected rules unjudged:
nothing they cover is closed, and the run reports
`not assessed <check>: <reason>`, naming the first few paths. `defend run`
exits 0 only when every weakness is verified closed, nothing is pending and
every check could look. `defend status` repeats the not-assessed lines and
exits 1 while any remain. The secret scan reads every tracked file, those
under `node_modules` included, up to 50,000 files, 32 MiB each and 1 GiB in
total, and names the file a finding is in, never the value. Submodules and
links that git tracks hold no content of this repository and are skipped. A
sparse checkout always reads as partial, because tracked files are missing
from the working tree.

A linked file hides nothing but itself. The link is never followed, so the
rules that would have read the file's own mode or age are left unjudged and
the path is named; every other rule is judged as usual. A linked key is also
reported as a weakness. A weakness open on a file does not close because a
link took the file's place, and an estate with a linked `.env` reports it as
not assessed on every run: check the target's mode yourself.

The state file is a cache. A remediation runs only for a weakness a check
reported in that same run. A weakness that exists only in the stored state is
escalated to you and nothing is done about it.

The defender refuses to start when one of its own paths (`.nomark`,
`.nomark/private`, `.nomark/private/defend`, the state file, the decision
ledger) is a symbolic link or not a regular file or directory. It reads and
writes none of them through a link. If you did not put the link there, treat
the estate as tampered with.

Key rotation retires the old ledger, installs the new key, then installs the
new ledger, so the load-time verifier never sees a key and ledger that
disagree. It signs a recorded file again only if the file still matches its
record when the rotation starts, and refuses to start when one does not. A
recorded file that changes while the rotation runs is not signed again: the
result counts it as `drifted`, and the verifier flags it until you attest it.
`--exposure` is for a key that may have leaked: it re-signs nothing, keeps no
copy of the old key, and leaves you to review memory and run
`nomark-secure memory attest`. A ledger another writer creates during the swap
is set aside in the retired directory and counted. A writer that takes no lock
can still create one in the instant before the new key lands; it is set aside
straight after, or on `--resume` if the run died in between. A recorded file
that is a link, a pipe, a device or larger than 64 MiB is never opened and
counts as changed. `--resume` finishes an interrupted rotation and never puts
the old key back. When it cannot continue it names the retired copy and the
journal file to delete, and the next rotation clears what the abandoned one
staged.

`defend monitor` and `defend triage` report and never act. The monitor reads
Combined Log Format or JSON-lines access logs for three things: identifiers
the ARTEX attack agent sends, a source that keeps probing after repeated
denials, and a sweep of script bundles. It exits 0 only when the whole input
was read and nothing was found. It exits 1 for a signal or for a partial look,
and the summary says which: nothing parsed from a log that is not empty, a
line over 8,192 bytes dropped, a source evicted, or a step back in time. Lines
up to 1,024 places out of time order are put in their place, which covers a
server that stamps the start of a request and writes the line when it ends. A
step back further than that restarts that source's windows and is counted:
pass files oldest first, or sort the log by time. Memory stays bounded
whatever the log holds, under 512 MB at the default of 50,000 sources. Numeric
timestamps are read as seconds, milliseconds, microseconds or nanoseconds by
their size. Thresholds live in
`patterns/defend/attacker-indicators.json` and are uncalibrated defaults; tune
them against your own traffic. Triage reports `partial` when a search root is
missing or cannot be read.

Limits, stated plainly:

- The decision ledger and the state file are not signed. Anything that can
  write `.nomark/private/` can forge a record, and could equally replace the
  key itself. The gate stops the defender acting unattended; it is not a
  boundary against a local attacker.
- The owner check reads `CLAUDECODE` and `NOMARK_AGENT` from the environment
  and requires a terminal. That raises the bar. It is not a sandbox.
- Static indicators are strings and ports an operator can change. No signal
  is not proof of absence.
- Patching is a plan. The package never edits a manifest or a lockfile. An
  advisory whose module name or version range cannot be carried exactly gets
  no proposed override; you read the advisory and choose one. The plan follows
  the last audit that was read: an audit that lists nothing removes the old
  plan, and one that could not be read leaves it.
- A signal record stores a keyed tag of the source address, not the address.
  The key sits in `.nomark/private/defend/source-salt`, beside the ledger, so
  the tag hides the address from a reader of the ledger alone and from no one
  who can read both.
- The memory-integrity ledger is read by path after it is checked to be a
  regular file. A local writer who swaps it between the check and the read is
  not stopped.
- The lock records the process, the host and, on Linux, the pid namespace. A
  lock left by a dead process on the same host and namespace is taken over.
  One taken on another host, in another container, or by a build that
  recorded only a pid is never taken over, because a pid from elsewhere says
  nothing here. The run stops and names
  `.nomark/private/defend/state.lock`; delete it once no run is active.
- A run that dies while taking over a stale lock leaves
  `.nomark/private/defend/state.lock.steal`. Later runs stop and name it;
  delete it once no run is active.
- To reset the state, delete `.nomark/private/defend/state.json`; the next
  run rebuilds it. A state file written by an earlier build may fail
  validation; delete it the same way.

## Licence

Apache-2.0 — see [LICENSE](./LICENSE). The grant covers this package's
`src/` and `bench/` source. The bundled `patterns/` data files are **not**
covered by this grant; they remain proprietary to NOMARK and are distributed
in the npm tarball under their own terms pending an owner decision.

Trademarks: the Apache-2.0 licence grants rights only to the licensed copyright
and associated patent rights. No licence is granted to use the NOMARK name,
logos, branding, trade dress, or other trademarks except as separately
authorised in writing by NOMARK.
