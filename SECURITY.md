# Security Policy

## Reporting a vulnerability

Please report security vulnerabilities privately — do **not** open a public issue.

- Preferred: use GitHub's private vulnerability reporting (**Security → Report a vulnerability**) on this repository.
- You will receive an acknowledgement within 3 business days. We will coordinate a fix and disclosure timeline with you before any public advisory.

Please include: affected version/commit, a minimal reproduction, impact, and any suggested fix. Reports with working proof-of-concepts are prioritised.

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | Yes |
| < 1.0.0 | No |

## Scope notes

Hydra's threat boundary is a mistaken or prompt-injected agent that can only reach the daemon with an agent token. A process with direct OS read/write access to the data directory, signing keys, or connector credentials is **out of scope** by design (see [`docs/threat-model.md`](docs/threat-model.md)) — run the agent as a separate OS user or container/sandbox. Findings that require such access, physical access, or a compromised host are not treated as Hydra vulnerabilities.

In scope: decision-path bypasses (evaluation order, registry/AGT gate, rules, caps), approval/authorization flaws, audit-chain or signature verification failures, crash-recovery double-execution, parser memory-safety or panics on untrusted input, and secret leakage in logs/errors.
