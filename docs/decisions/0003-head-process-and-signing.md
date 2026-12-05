# 0003: Process-isolated heads and local signing key

- **Status:** Accepted; head contract and signed-log library merged in PRs #5 and #6; end-to-end integration in progress
- **Date:** 2026-12-05

## Context

PR #3 delivered an action-gate prototype with an in-process AGT adapter and in-memory aggregate reservations. Part 0 of `HYDRA_PRD.md` requires executable heads, a core-owned signed log, and atomic aggregate limits. Moving the evaluator to a child process without relocating authority would reset counters on restart and allow concurrent core processes to race.

## Decision

- The core launches each `hydra-head-<name>` executable and communicates through the versioned JSON-lines contract in `HYDRA_PRD.md` §0.13. The core does not import head packages.
- The core owns trusted context, aggregate reservations, and the shared event log. It serializes reservation with durable decision logging, passes trusted context and the computed action hash to the head, and never returns `allow` unless the signed log append succeeds.
- Heads return decisions and unsigned event fields only. The core adds ordering, timestamps, hash-chain fields, and signatures.
- Serialize the base event with RFC 8785 JCS, hash it with SHA-256, and have Ed25519 sign the 32 digest bytes. The base event includes `prev_hash` but excludes `hash` and `signature`; serialize the completed JSONL record with JCS and append one newline.
- Use Ed25519 for per-install event signing. `hydra init` creates a keypair in a per-user configuration directory, separate from the repository and log. The signature key ID is the lowercase SHA-256 fingerprint of the raw public key. On POSIX, use mode `0700` for the key directory and `0600` for the private key. Never silently replace a missing or invalid key. Display/export the public-key fingerprint as the trust anchor.
- This local key-file scheme detects log edits only when verification trusts the public key independently. It does not protect against a malicious process controlling the same user account. Key rotation and OS key-store integration are deferred.

## Alternatives considered

- **Keep the AGT adapter in-process:** rejected because it violates the head process contract and gives the core a direct dependency on a head.
- **Keep aggregate counters only inside the actions head:** rejected because a restart loses them and concurrent Hydra processes can maintain conflicting totals.
- **Require an OS key store for v1:** deferred because it adds platform-specific setup and complicates unattended/headless use. A user-only local key file is an explicit v1 trade-off.

## Consequences

The shared manifest/protocol/event schemas, example executable, generic subprocess client, and signed-log/key library were merged in PRs #5 and #6. Tests cover process failures and limits, key handling, JCS serialization, hash-chain and signature verification, tampering, and concurrent appends. The log format is fixed to RFC 8785 JCS, SHA-256, and Ed25519. CLI discovery, the standalone AGT head, user-facing log commands, and integration of action evaluation and reservations with `append_transaction` remain outstanding. Action decisions must use this transaction before side effects are exposed.
