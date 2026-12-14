# 0005: Phase 8 re-scoped — Telegram operator control plane replaces the embedded dashboard in v1

- **Status:** Accepted (owner-approved 2026-12-14). Docs-only amendment: `HYDRA_PRD.md` §1.2/§3.1/§4.1/§4.8/§4.11/§4.12 + new §4.14, §5 Phase 8 split (8.1/8.2/8.3), §6 T25–T27, and this record. **No Phase 8 code is implemented by this decision** (Phase 8 was subsequently implemented, 8.1–8.3, and merged via PR #26). Related: decision `0002` decision 2 (v1 scope), PRD §5 Phase 8 (was: Dashboard), §6 (was: T23), PR #25 (Phase 7 merged, `main` @ `958aefb`).

## Context

The original Phase 8 was an embedded read-only dashboard (`ui/index.html` via `include_str!`, admin token prompted in-memory, all dynamic fields via DOM `textContent`, gated by T23). The owner instead wants to manage Hydra from Telegram first ("the dashboard will come but later"), with setup that is very easy in the Hydra terminal: connect Telegram by providing the bot token and chat id in the terminal. Phase 7 (workflows/LLM, T21–T22) has merged (PR #25), so Phase 8 is the next v1 phase and its scope is the owner's to change before any code exists (`ui/` was never created; no dashboard code, tests, or routes exist today — verified by repo search).

## Decision

1. **Phase 8 = Telegram operator control plane (§4.14), not the dashboard.** Scope is strictly: status (`/status`, `/runs`, `/run`), alerts (`approval_requested`/`dead_letter`/`needs_reconciliation` pushes), and approve/reject/resolve. Explicitly excluded and refused over chat: starting workflows, submitting actions, `hydra kill`, config/policy edits, token display/rotation. Split (fail-closed, one micro-step at a time per §0):
   - **8.1** Bot API client (daemon-side outbound `getUpdates` long-poll only, `reqwest` rustls already pinned) + owner-chat allowlist + terminal setup (`hydra telegram setup`/`test`/`status`, §4.14) + read-only commands. Adds the §4.11 `GET /v1/runs` list seam (no list endpoint exists today).
   - **8.2** Approve/reject/resolve over Telegram through the existing §4.11 handlers (daemon uses its stored admin token; chat never carries a token), `action_hash` fence preserved, single-use callback nonces, audit identity `telegram:<chat_id>` in the existing §4.8 `approver` field.
   - **8.3** Proactive alerts on committed events, persisted alert cursor (no re-alert on restart), happy-path smoke (setup → `needs_approval` alert → approve in chat → executes).
2. **Dashboard deferred post-v1.** `ui/index.html`, the embed, and T23 are removed from the v1 gate (Phase 9 gate is now T01–T22 + T24–T27). The dashboard may return post-v1 (PRD Part 2, v2 row) only on owner re-approval, keeping its original safety rules (in-memory token prompt, `textContent` only).
3. **Easy terminal setup is part of the contract (§4.14).** Bot token + owner chat id are entered in the Hydra terminal (`hydra telegram setup`: no-echo prompt or `$HYDRA_TELEGRAM_BOT_TOKEN`, `getMe` validation, owner chat discovered via `getUpdates` `/start` or `--chat-id`), persisted to `<data_dir>/telegram.json` (`0600`, never printed/logged/committed, create-new without `--force`), verified by a test message. `hydra.yaml` carries only a non-secret optional `telegram:` block (`enabled`, `token_env`, `poll_timeout_secs`); `<data_dir>/telegram.json` wins over the env var when both exist. Unconfigured/disabled = Telegram off, daemon unaffected.
4. **Fail-closed transport.** Outbound polling only — no `setWebhook`, no public listener, loopback daemon unchanged. Non-owner chats, unknown commands, malformed updates, and missing allowlist/config are ignored/refused with zero state change. Telegram failure never blocks the decision path (alerts are post-commit, best-effort).

## Alternatives considered

- Keep the dashboard as Phase 8 and add Telegram later: rejected — owner wants phone-first operation now; dashboard work would delay the control plane the owner actually uses daily.
- Telegram webhook (inbound HTTPS): rejected — forces a public endpoint/reverse-proxy + TLS surface on a loopback-only daemon for no v1 benefit; outbound long-poll reaches through NAT with zero inbound ports.
- Full remote control from chat (start workflows/actions): rejected — widens the blast radius of a chat compromise beyond the admin-gated approval surface that already exists; owner explicitly scoped Phase 8 to status/alerts/approvals.
- Store the bot token in `hydra.yaml`: rejected — `hydra.yaml` is operator-edited/committed-able config; the token belongs in the `0600` `<data_dir>` secret discipline (§4.11), referenced from YAML only by env-var name.

## Consequences and follow-up

- PRD: Key-decisions header, §1.2, §3.1, §4.8 redaction note, §4.11 (adds the `GET /v1/runs` 8.1 seam row), §4.12 (`hydra telegram` commands), new §4.14, §5 Phase 8 rewrite (8.1/8.2/8.3 + exit gate T25–T27), §6 (T23 deferred, T25–T27 added; heading T01–T27), Part 2 v2 row (dashboard post-v1). `docs/decisions/0002` decision 2 is **superseded in part** by this record (its "Phase 8 embedded dashboard" clause); 0002 is left intact as history per `docs/agent-context.md`.
- **Implementation:** not started at decision time — the Phase 8 build needed separate owner approval ("approve 8.1"), then followed the micro-step workflow (8.1 → pause → 8.2 → pause → 8.3), each ending with `cargo test --all-features`, clippy `-D warnings`, `cargo fmt --check`, README update, and a report (§0/§7). Phase 8 (8.1–8.3) is now implemented and merged via PR #26. New dependency verification (`reqwest` features for the Bot API client) happens at 8.1 against the pinned `Cargo.lock` (already present transitively); no dependency is added by this doc change.
- Known seams the implementation must respect (verified 2026-12-14): approval/resolve handlers in `crates/hydra-server/src/lib.rs` hardcode `approver = "admin"` today, so 8.2 must thread `telegram:<chat_id>` through the same §4.11 path (no new event kind); there is no runs-list endpoint yet (8.1 adds `GET /v1/runs`); `hydra.yaml` is strict (`deny_unknown_fields`), so the §4.14 `telegram:` block needs loader support in `hydra-policy` at 8.1.
- If a future change reinstates the dashboard in v1 or widens Telegram beyond status/alerts/approve/reject/resolve, supersede this record with a new `docs/decisions/NNNN-*.md` and amend `HYDRA_PRD.md` per `docs/agent-context.md`.

