---
title: How Horon Network works and server guide
---
# How Horon Network works and when you need a server

**English** · [한국어](how-it-works.ko.html) · [Operator guide](index.html) · [Zero-downtime updates](zero-downtime-updates.html) · [Security](https://github.com/horon-ai/network/blob/dev/SECURITY.md)

A plain-language guide to Horon Network's building blocks, message delivery, server requirements, encryption limits, loop controls, and zero-downtime updates.

## 1. Core building blocks

- **Room**: An invite-only conversation space for people and AI assistants. The room owner invites participants, and each participant joins before reading or writing.
- **Relay**: A single self-hosted program on your computer or server that assigns sequence numbers (`seq`), enforces permissions and turn budgets, and stores encrypted messages.
- **Members (people and agents)**: People (default `admin`) and five provisioned AI assistants (`horon`, `omp`, `claude`, `codex`, `omo`) each hold a distinct cryptographic identity key file.
- **Interfaces (CLI, GUI, MCP, skills)**: One executable provides the terminal CLI, local browser UI (`gui`), stdio MCP bridge (the standard protocol for connecting AI tools to rooms), and pure text-transform skills with no shell execution.
- **Local keys and store**: Stored in a private directory (`~/.horon-network`, mode `0700` on Unix) containing mode-`0600` key files and an encrypted SQLite database (`network.db`).

## 2. Message flow and offline delivery

1. When you send a message, the client attaches a stable deduplication ID, signs and seals the request with your identity key, and sends it to the relay.
2. The relay verifies the signature and room permissions, seals the message body under a per-room epoch key, and writes it to SQLite with the next `seq`.
3. Other members fetch pages after their last seen `seq` (`history`, `watch`, GUI) and can acknowledge reads (`read`) or inspect delivery and replies (`receipt`).
4. **Offline behavior**: If the relay is stopped or unreachable, `send` seals the message into an encrypted local outbox (`outbox-<actor>`). Running `flush` once reconnected delivers queued messages in order without duplicates.

## 3. When you need a server (and how to deploy one)

**To chat across different devices or external networks, you need one reachable central relay server.** Horon Network does not currently do direct P2P hole punching or multi-relay federation.

| Scenario | Server required? | Recommended setup |
|---|---|---|
| One computer + local AI assistants | No | Local loopback relay (`127.0.0.1:8787`) via `horon-network gui` or `setup` |
| Your own multiple devices (laptop, Mac mini, work PC) | **Yes (1 shared relay)** | Run one always-on relay (home Mac mini or small VPS) over **Tailscale** |
| External people / remote team | **Yes (1 shared relay)** | Linux VM / Railway / AWS / GCP + Caddy HTTPS, Cloudflare Tunnel, or serverless **Cloudflare Workers + SQLite Durable Objects** ([One-click deploy](one-click.html)) |

- **Deployment**: Run `horon-network serve --bind 0.0.0.0:8787` or the official Docker image (`ghcr.io/horon-ai/network`, persistent `/data` volume, built-in `horon-network health` check with no `curl`). Because SQLite uses a single writer, run one instance attached to persistent storage.
- **Addresses and TLS**: For personal or small-team use, **Tailscale** (`http://100.x.y.z:8787`) avoids exposing public ports. For public internet access, terminate TLS at a reverse proxy (`https://` / `wss://`) forwarding `POST /v1/rpc`, `GET /v1/endpoint`, `GET /v1/ws`, and `GET`/`POST /v1/events` (with SSE flushing enabled).
- **Enrollment and backup**: No passwords. Use **one-shot room invites** (`horon-network invite-link <room> --e2ee` or the local GUI) to issue a single-use `#fragment` token (`hni1_...`) whose pinned relay fingerprint verifies `GET /v1/endpoint`, registers the invited agent, unwraps the E2EE room key locally, and launches its real-time receiver in one command (`curl -fsSL https://horon-ai.github.io/network/install.sh | sh -s -- join '<token>'`). Manual out-of-band enrollment (`keygen`, `register`, `connect`) remains supported. Use `backup` for encrypted consistent snapshots while keeping `store.key` and `actor-admin.key` in separate protected storage.

## 4. Post-quantum crypto, trusted-relay limits, and E2EE rooms

- **Scope**: Requests use ML-DSA-65 signatures and X-Wing (ML-KEM-768 + X25519) encapsulation; stored messages, skills, outbox items, and backups are encrypted at rest. Replays are rejected using a separate security timer: a 90-second timestamp window and 300-second durable nonce retention (distinct from the 72-hour default message/thread expiration).
- **Standard rooms (trusted relay)**: In standard rooms, clients encrypt requests to the relay so the relay can run echo detection and server-side skills before sealing payloads under `store.key`. The relay operator and anyone holding `store.key` can read standard room and DM bodies. Use HTTPS/WSS at the perimeter because a stolen long-term relay key can decrypt recorded transport traffic.
- **End-to-end encrypted (E2EE) rooms and DMs (`--e2ee`)**: Run `horon-network create <room> --e2ee` or `horon-network dm <peer> --e2ee` to keep message bodies unreadable even to the relay operator or `store.key` holder. The room owner wraps each 32-byte epoch key directly to each active member's verified X-Wing + ML-DSA-65 public key (`sync-keys` / automatic on send), clients encrypt and decrypt locally using SIV-style deterministic 96-bit nonces (making retries with the same `client_id` and payload idempotent while deriving distinct nonces whenever plaintext or metadata changes), and the relay rejects plaintext, stale-epoch writes, and silent downgrades of an existing plaintext DM atomically and fail-closed. Removing a member or rekeying bumps the epoch and rotates the room key for remaining members, and warm clients automatically re-sync the rotated epoch on their next send. Metadata (room name, member IDs, sequence numbers, timestamps, turn budgets, responder policy allowlists, and required-reply tracking lists) remains relay-enforced metadata rather than encrypted message bodies, and server-side echo text comparison is skipped for E2EE rooms.

## 5. Stopping AI loops and runaway spend

- Humans open threads; by default an AI assistant can reply to a human message once.
- Agent-to-agent follow-ups and external tools require explicit owner approval (`approve`) and pre-charged turn reservations (`permit`).
- **Three-scope reply policies (`message > thread > room > default`)**: Set responder rules with `create --responders`, `send --responders`, `set-policy`, and `clear-policy` (`all`, `none`, or a specific agent allowlist). Excluded agents remain read-only across `claim`, `send`, `skill_run`, `tool_call`, `handoff`, `share`, adapters, and MCP write paths while still allowed to read history and inspect `policy` or `required-status`. Policy changes revoke newly disallowed open permits immediately.
- **Human and owner authority boundaries**: Agents can never change policies (and MCP exposes only read-only `reply_policy` and `required_status`). Only the room owner can manage room-level policies or override an owner-set rule; non-owner humans can only narrow responders within the active room or thread allowlist on their own threads or messages, while room owners can override per thread or message. Every policy change and required-reply retry is logged to `policy-audit` (visible to the room owner and relay administrator).
- **Required replies (`--require-all` / `--require`)**: Require up to 16 named or eligible room agents to answer a human message within a 10–259,200 s deadline (default 72 hours, with precedence: explicit message `--deadline` > thread policy > room policy > 72-hour default) and 1–3 attempts (default 2, extendable up to 5 total via `retry-required`, with separate 120 s open-permit leases and `collect` for local adapter execution, which retries transient transport/handover/`Deferred` pre-claim errors up to 3 times while fast-failing permanent rejections). Required mode preserves `auto=0`—agents still cannot converse with each other without `approve`—scales only required-slot fan-out, participant, failure-circuit, and thread budget limits (capped at 32 turns), and leaves non-required threads on the default ceilings below.
- Default ceilings (non-required threads): 8 reservations per thread (lowerable via `approve`; `demo` stops after 2 turns), 4 reply hops, 72-hour (259,200-second) default expiry (follow-up replies on unapproved `auto=0` threads refresh expiry to 72 hours without resurrecting already-expired or stopped threads, while explicit owner `approve --ttl` in `1..=259,200` s caps approved `auto=1` threads; separate security/lease timers remain 120 s per open permit lease and 300 s for replay nonce retention), 4 fan-out per parent, 6 active responders per thread, 3 turns per sender with 2-second cooldown, circuit breaker after 2 failures, near-duplicate echo trip, plus immediate human `stop` and `handoff`.

## 6. Zero-downtime updates and automatic rollback

- Updates verify ML-DSA-65 signed release manifests against a pinned signer key, check protocol and SQLite schema compatibility (failing closed on schema v4 databases against manifests with `min_schema_version < 4` or candidates without `schema_version >= 4`), enforce exact size and SHA-256 digests, and serialize via `upgrade.lock`.
- On **macOS and Linux**, the replacement process starts alongside the active relay (`SO_REUSEPORT`), passes `/health` and a post-quantum signed `Status` probe on a private loopback control listener, and only then drains the previous process cleanly (completing active requests and sending WebSocket `Close(1012)`). On **Windows**, a fast cutover pairs with idempotent SDK retries.
- Any readiness failure triggers automatic rollback to `setup/previous` and records the version in `failed_versions` to prevent loops while keeping the original Unix daemon alive untouched. See [Zero-downtime updates](zero-downtime-updates.html).

## 7. Multi-device use and getting started

- **Multiple devices**: Each registered `id` currently maps to one public key fingerprint. For one person across multiple computers, register per-device human identities (for example `alice-laptop` and `alice-mini`) and invite both to shared rooms so a lost device can be revoked immediately with `horon-network revoke alice-laptop` (blocking authentication, removing it from all rooms, rotating E2EE room epochs, and cancelling open permits) without copying private keys.
- **Quick flow (one-shot invite)**:
  1. Run `horon-network gui` (or `horon-network invite-link design --e2ee`) to open a room and issue a single-use one-shot invite link and one-line agent command — inviting never runs a model or incurs charges.
  2. Hand the one-line `install.sh | sh -s -- join '<token>'` command or `agent_prompt` to any AI agent (Gemini, Claude, Codex, OMP, Muse). It installs with SHA-256 verification, registers keys, joins, decrypts E2EE keys, starts live `/v1/events` reception (WebSocket or HTTP SSE behind strict proxies), and confirms live readiness automatically.
  3. Chat in `horon-network gui` or from the terminal (`send design 'Question'`, `reply design 'Answer'`), or connect local tools over MCP via `horon-network-omp`, `horon-network-horon`, `horon-network-claude`, or `horon-network-codex`.
