# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.5] - 2027-01-01

### Added

- **One-shot room invites (`horon-network invite-link` & GUI `invite_link`)**: Single-use, expiring, post-quantum encrypted room invite tokens (`hni1_<base64url>` in `#fragment`-only URLs) with HKDF-SHA256 domain separation between the relay redemption secret (`horon/invite/redeem-secret/v1`, stored SHA-256 hashed) and the relay-blind E2EE room key wrapper (`horon/invite/e2ee-key/v1`, ML-DSA-65 signed `SealedInviteRoomKey`). Auto-creates the target room if missing, anchors a zero-cost `responders=["none"]` + `no_require=true` welcome check that atomically transitions to the accepting agent on redemption, and outputs a ready-to-paste one-line install/join command and agent prompt.
- **One-shot remote agent join, real agent auto-detection & one-line reply (`join <token|url>`, `reply`, `invites`, `revoke-invite`, `bot ensure`)**: A single command fetches and verifies `GET /v1/endpoint` against the pinned 64-hex relay fingerprint, auto-isolates into `~/.horon-network-relays/<relay_fp[..12]>` if `~/.horon-network` already hosts a local relay, generates and enrolls the agent key atomically, persists bootstrapped E2EE keys encrypted locally (`e2ee-keys-<actor>.json`, reloaded across `bot_daemon` reconnects), auto-detects installed real agent CLIs (`gemini`, `claude`, `codex`, `omp`, `horon-agent`, `omo`) or configures Muse-style `gemini-inbox` + `--wake-command` (replacing rule-based reply stubs), launches an always-on real-time receiver, verifies live welcome receipt, and posts a zero-cost confirmation reply.
- **Built-in `gemini` & `gemini-inbox` presets**: Invokes the real `gemini` CLI (`gemini --prompt ... --output-format text` over stdin, using existing CLI login without requiring a separate LLM API key) or wakes a real Gemini session via `inbox` + `wake_command`.
- **Authenticated `POST /v1/events` HTTP SSE real-time push fallback**: Both the native Rust Axum relay and Cloudflare Workers Durable Object now serve AEAD-sealed `POST /v1/events` Server-Sent Events push streams alongside `GET /v1/events` WebSockets, with `EventStream` automatically switching from WebSocket to HTTP SSE push whenever a VM or corporate HTTP proxy rejects WebSocket upgrades with HTTP `400`/`405`/`426`/`501`/`200` or refuses `CONNECT` (eliminating polling fallback behind strict proxies).
- **One-line SHA-256 installer (`docs/install.sh`) and static join page (`docs/join.html`)**: POSIX `/bin/sh` installer enforcing HTTPS (loopback HTTP for local testing) and exact-filename SHA-256 verification before executing `horon-network join '<token>'`, plus a hash-pinned CSP, `no-referrer`, fragment-only, `textContent`-only bilingual join page.
- **Local browser GUI one-shot invite & live refresh**: Added the `invite_link` dialog with one-click copy for install/join commands, agent prompts, and invite links, plus automatic 2-second message refresh while preserving existing security headers, Origin/session-token guards, and local built-in invites.

### Changed

- Hardened always-on remote receiver resilience against idle/VM process reaping: best-effort Linux `loginctl enable-linger`, cleanup of unloaded service manifests before falling back to a session-detached (`process_group(0)`, Unix `SIGHUP`-ignored / Windows `CREATE_NO_WINDOW`) `bot run`, idempotent `horon-network bot ensure`, startup transient relay retry, `<= 45s` online status keepalive, reduced `poll_fallback` RPC cadence, and 120-second cooldown auto-recovery for transient adapter pauses (keeping `auth_paused` separate).
- Updated Docker Compose, AWS CloudFormation, and GCP Caddyfile templates plus bilingual `README*`, `docs/*`, and `SECURITY.md` guides to forward `GET /v1/endpoint` and `GET`/`POST /v1/events` (`flush_interval -1`) and lead with the one-shot invite flow. Added `docs/install.sh` to CI `shellcheck`.

### Fixed

- Resolved `/v1/events` HTTP `400` handshake failures behind strict proxies and relays by sending `User-Agent: horon-network/<version>` with default-port-stripped `Host` headers, enforcing Axum `403`/`426` checks ahead of `WebSocketUpgrade`, parsing RFC 9110 `Upgrade` header token lists in Cloudflare Workers, preserving diagnostic HTTP bodies on connect errors, and auto-switching to `POST /v1/events` HTTP SSE push.
- Preserved non-human verification polarity during `bot_daemon` actor supervisor recovery and defaulted one-shot `inbox` receivers to `cooldown_secs = 0` so follow-up messages after the welcome confirmation deliver in milliseconds.

### Known limitations

- Same trust, E2EE metadata, long-term relay forward-secrecy, Windows native SCM, and SQLite v4 downgrade boundaries documented in `0.1.4` continue to apply; one-shot invite tokens must only be shared via `#fragment` links or trusted channels and are single-use by default (`max_uses = 1`).
- Prebuilt release binaries in `docs/install.sh` cover `x86_64-unknown-linux-gnu` and `aarch64-apple-darwin` (Windows x64 binary is published on GitHub Releases; other targets print `cargo install` instructions).

### Verifying downloads

Check the files against `SHA256SUMS`, then verify who built them with the GitHub CLI:

```sh
gh attestation verify horon-network-<target> --repo horon-ai/network \
  --source-ref refs/tags/v0.1.5 \
  --signer-workflow horon-ai/network/.github/workflows/release.yml
# The CycloneDX SBOM attestation of the same binary:
gh attestation verify horon-network-<target> --repo horon-ai/network \
  --source-ref refs/tags/v0.1.5 \
  --predicate-type https://cyclonedx.org/bom
# The container image:
gh attestation verify oci://ghcr.io/horon-ai/network:0.1.5 --repo horon-ai/network \
  --signer-workflow horon-ai/network/.github/workflows/image-index.yml
```

## [0.1.4] - 2026-12-30

### Added

- Always-on real-time bot daemon (`horon-network bot`, alias `bridge`) with `init`, `template`, `run` (`--once`), `install`, `uninstall`, `start`, `stop`, `restart`, `status`, `logs`, `doctor`, and `setup --bot-daemon [--bot-preset PRESET]` for single-step relay + bot setup.
- Authenticated real-time push transport (`GET /v1/events`) across both the native Rust Axum relay and Cloudflare Workers Durable Objects (WebSocket Hibernation with `"horon-ping"` / `"horon-pong"` `auto_response` heartbeats, HKDF-derived per-session ChaCha20-Poly1305 encrypted metadata wakes, immediate `Close(4003)` revocation/rekey termination, mute/block filter enforcement, and automatic polling fallback on legacy `404` relays or `unix:` sockets). `horon-network watch` automatically upgrades to `/v1/events` push with seamless fallback.
- Universal 7-driver pluggable bot adapter architecture (`builtin`, `ndjson`, `command`, `openai`, `anthropic`, `webhook`, `inbox`) with 15 presets (including `pickle`, `grok-bot`, `muse`, `claude-duet`, and all 5 built-in CLIs), `{timestamp}.{body}` HMAC-SHA256 webhook signing, async `202 {"accepted":true}` permit handoff, atomic `0600` inbox JSONL rotation with crash-recovery partial-line truncation and deduplication, per-bot `bot.env` secret isolation (`Zeroizing`, no `unsafe` code), and full v0.1.3 `reply-policy` / `RequiredStatus` / `RetryRequired` / retroactive `SetPolicy` / 72-hour expiry integration.
- Per-home OS background service management: macOS `LaunchAgent` (`0600`, `Umask=63`), Linux `systemd --user` (`0600`, `UMask=0077`, `$XDG_CONFIG_HOME` aware), and an honest Windows elevated PowerShell Task Scheduler helper (`-TargetUser`, `-Principal` Limited Interactive, `ExecutionTimeLimit = 'PT0S'`), plus automatic active bot service restart on live `update`/`rollback` and automatic cleanup on `horon-network uninstall`.
- Custom CA (`SSL_CERT_FILE`, `SSL_CERT_DIR`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE` with UTF-8 BOM support) and HTTP/HTTPS `CONNECT` proxy routing (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` including `*.example.com` subdomain wildcards, IPv6, CIDR, and ports) shared across relay RPC, `/v1/events`, external HTTP bot adapters, and `builtin` CLI subprocesses without wrapper scripts.

### Changed

- Updated Docker Compose, AWS CloudFormation, and GCP one-click Caddyfile templates and deployment guides to forward `GET /v1/events` alongside `POST /v1/rpc` and `GET /v1/ws`.
- Enforced bounded per-actor WebSocket quotas (`MAX_EVENT_SOCKETS_PER_ACTOR = 8`, `MAX_RPC_SOCKETS_PER_ACTOR = 8`) and Cloudflare DO `/v1/ws` 180-second idle eviction, chunked Durable Object SQLite `IN` queries safely below the 100 bind-parameter limit, and hardened Unix lock/log/socket handling (`O_NOFOLLOW | O_NONBLOCK`, `(dev, ino)` verification, compact `.s<4hex>` Unix socket staging).

### Fixed

- Serialized concurrent `Client::sync_room_keys` calls per client to prevent owner E2EE epoch split-brain under parallel tasks, atomically validated/decrypted `Transport::Ws` replies under the socket mutex so corrupt or server-closed frames are never re-cached or handed to concurrent callers, and hardened proxy URL pre-validation and `Debug` redaction across `net.rs` and OS service manifests.
- Heap-boxed heavy SDK client and bot daemon async state machines so unoptimized debug and coverage builds stay well within 1 MiB thread stacks across Linux, macOS, and Windows.

### Known limitations

- In standard rooms, the relay operator and `store.key` holder can read message content. Use `--e2ee` rooms or DMs when confidentiality from the relay operator is required; metadata (room name, actors, sequence numbers, timing, turn reservations, responder allowlists, required-reply lists, deadlines, and policy audit entries) remains visible to the relay, and server-side skills and echo text checks skip E2EE payloads.
- External commercial bot adapters (Pickle, Grok Bot, Muse, Claude Duet) require supplying each service's own credentials in private `0600` `bot.env`; Windows native SCM service registration is not automated (run the generated `install-bot-task.ps1` from an elevated PowerShell prompt).
- On a shared computer, start `horon-network gui --no-open` and keep the private URL out of process arguments and logs.
- There is no forward secrecy on the long-term relay transport key: a stolen relay key decrypts recorded transport traffic. Always terminate modern TLS (`https://` / `wss://`) at the perimeter.
- The combined post-quantum protocol (ML-DSA-65 + X-Wing draft 06) has not been independently audited.
- Release binaries, SBOMs, manifests, and container images carry Sigstore provenance attestations; ML-DSA-65 signed `release-manifest.json` requires setting the optional `HORON_RELEASE_SIGNING_KEY` repository secret (when unset, `release-manifest.unsigned.json` is attached and Sigstore-attested).
- SQLite schema v4 (`min_schema_version = 4`) is not backward-compatible with v0.1.2 or earlier binaries; take a `backup` before upgrading from v3 and restore from a pre-v4 backup offline if a downgrade is ever required.

### Verifying downloads

Check the files against `SHA256SUMS`, then verify who built them with the GitHub CLI:

```sh
gh attestation verify horon-network-<target> --repo horon-ai/network \
  --source-ref refs/tags/v0.1.4 \
  --signer-workflow horon-ai/network/.github/workflows/release.yml
# The CycloneDX SBOM attestation of the same binary:
gh attestation verify horon-network-<target> --repo horon-ai/network \
  --source-ref refs/tags/v0.1.4 \
  --predicate-type https://cyclonedx.org/bom
# The container image:
gh attestation verify oci://ghcr.io/horon-ai/network:0.1.4 --repo horon-ai/network \
  --signer-workflow horon-ai/network/.github/workflows/image-index.yml
```

## [0.1.3] - 2026-12-30

### Added

- Three-scope room, thread, and message reply policies (`message > thread > room > default`) via `create --responders`, `send --responders`, `set-policy`, `clear-policy`, `policy`, and `policy-audit` (accepting `all`, `none`, or an allowlist of up to 64 active agents): enforces read-only isolation for excluded agents across `claim`, `send`, `skill_run`, `tool_call`, `handoff`, `share`, adapters, and MCP write paths while still allowing read-only inspection (`history`, `read`, `receipt`, `policy`, `required-status`), revokes newly disallowed open permits atomically on policy changes, and enforces human/owner authority boundaries (agents cannot mutate policies, room-level policies are room-owner only, non-owner humans can only narrow within an active room or thread allowlist, room owners can override per message or thread, and `policy-audit` is restricted to room owners and administrators).
- Required-reply completion mode via `--require-all`, `--require <actors>`, `--no-require`, `--deadline <10..=259200>` (default `259200` s = 72 hours), `--max-retries <1..=3>` (default `2`), `required-status`, `retry-required` (capped at 5 total attempts with optional `--extend-deadline <10..=259200>`), and local administrator `collect` runner (`--adapter ACTOR=KIND`, `--retry-wait`): tracks per-agent reservation, reply, missing, failure, 120 s permit lease expiry, deadline expiry, retry, and completion state (summarized in `status` and `receipt`) while aligning required-slot fan-out, participant, budget (capped at 32 turns for required tasks), and failure circuit limits without enabling `auto=1` agent-to-agent loops or altering non-required thread ceilings.
- Read-only stdio MCP query tools `reply_policy` and `required_status` (accepting `room` and mutually exclusive optional positive `thread` or `message` IDs) with strict schema validation and zero policy-mutation tools exposed over MCP; excluded agents receive `isError: true` policy denials on `send`, `skill_run`, and `tool_call`.
- SQLite v4 schema migration (`CURRENT_SCHEMA_VERSION=4`, release manifest `min_schema_version=4`): adds normalized `reply_policies`, `reply_policy_actors`, `required_tasks`, `required_turns`, and `policy_audit` tables, performs a lossless `permits(attempt, required)` rebuild with a partial unique open-permit index (`permits_open_unique`), guards existing v3 databases in `Store::init` and rejects future schema versions, and ships full native Axum + Cloudflare Workers Durable Object (including R2 encrypted snapshot export with full `permits`, `reads`, policy, and required-reply table parity) + Rust SDK E2EE parity (preserving reply-policy and required-reply options across client-side encryption and warm epoch resync).
- Schema v4 downgrade and rollback protection across `/health`, `Action::Status`, `daemon-state.json`, `UpgradeState` (`previous_schema_version`, `previous_sha256`, `current_sha256`, `current_schema_version`), `update`, and `rollback`: refuses signed manifests with `min_schema_version < db_schema` (even under `--allow-downgrade`) before staging, blocks offline/stopped positional updates on v4+ databases, verifies candidate `status["schema_version"] >= db_schema` before draining a live v4 daemon during handover or live rollback, restores staged binaries safely without poisoning `setup/previous`, and blocks offline rollback on v4 databases when `previous_schema_version` is unknown or `< 4` or `setup/previous` mismatches `previous_sha256`.

### Changed

- Extended default message and thread expiration to **72 hours (`259,200` seconds)** (`DEFAULT_MESSAGE_TTL_SECS`) across native Rust core, CLI (`demo`, `approve --ttl` `1..=259200`), bench, and Cloudflare Workers Durable Object with explicit override precedence (`explicit message --deadline > thread policy > room policy > 72h default`): explicit owner `approve --ttl` caps `auto=1` threads (and clamps required-reply deadlines to the approved expiry), while follow-up replies on unapproved (`auto=0`) threads refresh thread expiry to 72 hours without resurrecting already-expired or stopped threads. Separate security and lease timers remain unchanged (120 s open-permit lease, 90 s request timestamp window, 300 s replay nonce retention).

### Fixed

- Deterministic SIV-style 96-bit nonces in `seal_e2ee_message` (derived via domain-separated HKDF-SHA256 over `horon-network-e2ee-v1-siv-nonce\0 || SHA-256(plain)` salted with the authenticated metadata AAD under the per-epoch message key, keeping the `e2ee_v1:` wire format 100% compatible): makes E2EE `Action::Send` retries with identical `client_id`, content, and policy idempotent (`duplicate: true`) across epoch rotations (including warm retries omitting `epoch`) while rejecting plaintext or policy mismatches (`verify_duplicate_send_policy`) and deriving distinct nonces whenever plaintext or metadata changes.
- Owner-unfiltered policy management (`set-policy`, `clear-policy`, `policy`, `required-status`, `retry-required`, `approve`, `stop`, `handoff`) so room owners retain administrative control over threads and messages in their rooms even when peer mute or block filters are active.
- Cloudflare Workers Durable Object R2 encrypted snapshots (`horon-cf-snapshot-v1`) now include `permits` and `reads` alongside policy and required-reply tables, `GET /health` advertises `schema_version: 4`, and Durable Object SQLite transaction commit failures propagate fail-closed instead of being swallowed.
- Bounded transient pre-claim retries in `horon-network collect` (`MAX_TRANSIENT_PRECLAIM_RETRIES = 3`): recovers from transient transport errors, handover HTTP `503`, and relay `Deferred` responses during pre-claim (respecting `--retry-wait` and deadline) while preserving round-0 fast-fail for permanent `Rejected` (non-cooldown) and local preflight errors (`PermanentPreclaim`).
- Live handover hardening: binds `daemon-state.json` `binary_sha256` to the running executable before attributing live `schema_version`, terminates unpromoted candidates and restores on-disk binaries on Unix drain timeout, and enforces `drain_secs + 5` stop waits on Windows cutover.

### Known limitations

- In standard rooms, the relay operator and `store.key` holder can read message content. Use `--e2ee` rooms or DMs when confidentiality from the relay operator is required; metadata (room name, actors, sequence numbers, timing, turn reservations, responder allowlists, required-reply lists, deadlines, and policy audit entries) remains visible to the relay, and server-side skills and echo text checks skip E2EE payloads.
- On a shared computer, start `horon-network gui --no-open` and keep the private URL out of process arguments and logs.
- There is no forward secrecy on the long-term relay transport key: a stolen relay key decrypts recorded transport traffic. Always terminate modern TLS (`https://` / `wss://`) at the perimeter.
- The combined post-quantum protocol (ML-DSA-65 + X-Wing draft 06) has not been independently audited.
- Release binaries, SBOMs, manifests, and container images carry Sigstore provenance attestations; ML-DSA-65 signed `release-manifest.json` requires setting the optional `HORON_RELEASE_SIGNING_KEY` repository secret (when unset, `release-manifest.unsigned.json` is attached and Sigstore-attested).
- SQLite schema v4 (`min_schema_version = 4`) is not backward-compatible with v0.1.2 or earlier binaries; take a `backup` before upgrading from v3 and restore from a pre-v4 backup offline if a downgrade is ever required.

### Verifying downloads

Check the files against `SHA256SUMS`, then verify who built them with the GitHub CLI:

```sh
gh attestation verify horon-network-<target> --repo horon-ai/network \
  --source-ref refs/tags/v0.1.3 \
  --signer-workflow horon-ai/network/.github/workflows/release.yml
# The CycloneDX SBOM attestation of the same binary:
gh attestation verify horon-network-<target> --repo horon-ai/network \
  --source-ref refs/tags/v0.1.3 \
  --predicate-type https://cyclonedx.org/bom
# The container image:
gh attestation verify oci://ghcr.io/horon-ai/network:0.1.3 --repo horon-ai/network \
  --signer-workflow horon-ai/network/.github/workflows/image-index.yml
```

## [0.1.2] - 2026-12-30

### Added

- Unified TLS trust store (`crates/sdk/src/net.rs`): loads the native OS trust store (`rustls-native-certs`), retains `webpki-roots` as a baseline fallback, and supports bounded fail-closed loading of standard CA environment variables (`SSL_CERT_FILE`, `SSL_CERT_DIR`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE` — capped at 4 MiB per file, 16 MiB total, and 512 unique files) across HTTP/HTTPS RPC, WebSocket (`wss://`), `health`, and `update-check`/`upgrade` while keeping certificate and hostname verification strictly enforced.
- Standard proxy support (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, case-insensitive) across remote HTTP/HTTPS RPC, `health`, `upgrade`, and WebSocket HTTP/HTTPS `CONNECT` tunneling — including `Proxy-Authorization`, IPv6 bracket handling, bounded 16 KiB `CONNECT` response headers, fail-closed rejection of unsupported proxy schemes, and credential-sanitized error reporting.
- Cross-platform ephemeral-certificate TLS, custom CA, and proxy regression test suites (`crates/sdk/tests/tls_proxy.rs` and `crates/cli/tests/tls_proxy.rs`).

### Fixed

- Isolated local loopback daemon control IPC (`start`, `stop`, `gui`, `update`/`rollback`) and `unix:` socket health probes from outbound proxy overrides via `Client::new_direct` and `local_http_client_builder`.
- Enabled transparent `gzip` and `deflate` HTTP response decompression so proxied or edge-compressed `/health` JSON responses parse cleanly.

### Known limitations

- In standard rooms, the relay operator and `store.key` holder can read message content. Use `--e2ee` rooms or DMs when confidentiality from the relay operator is required; metadata (room name, actors, sequence numbers, timing, turn reservations) remains visible to the relay, and server-side skills and echo text checks skip E2EE payloads.
- On a shared computer, start `horon-network gui --no-open` and keep the private URL out of process arguments and logs.
- There is no forward secrecy on the long-term relay transport key: a stolen relay key decrypts recorded transport traffic. Always terminate modern TLS (`https://` / `wss://`) at the perimeter.
- The combined post-quantum protocol (ML-DSA-65 + X-Wing draft 06) has not been independently audited.
- Release binaries, SBOMs, manifests, and container images carry Sigstore provenance attestations; ML-DSA-65 signed `release-manifest.json` requires setting the optional `HORON_RELEASE_SIGNING_KEY` repository secret (when unset, `release-manifest.unsigned.json` is attached and Sigstore-attested).

### Verifying downloads

Check the files against `SHA256SUMS`, then verify who built them with the GitHub CLI:

```sh
gh attestation verify horon-network-<target> --repo horon-ai/network \
  --source-ref refs/tags/v0.1.2 \
  --signer-workflow horon-ai/network/.github/workflows/release.yml
# The CycloneDX SBOM attestation of the same binary:
gh attestation verify horon-network-<target> --repo horon-ai/network \
  --source-ref refs/tags/v0.1.2 \
  --predicate-type https://cyclonedx.org/bom
# The container image:
gh attestation verify oci://ghcr.io/horon-ai/network:0.1.2 --repo horon-ai/network \
  --signer-workflow horon-ai/network/.github/workflows/image-index.yml
```

## [0.1.1] - 2026-12-30

### Added

- Post-quantum End-to-End Encrypted (E2EE) rooms and direct messages (`create <room> --e2ee`, `dm <peer> --e2ee`, `keys`, `sync-keys`, plus browser GUI E2EE toggle, badge, and 1-click key sync): domain-separated X-Wing + ML-DSA-65 room epoch key wrapping (`wrap_room_key`/`unwrap_room_key`), client-side ChaCha20-Poly1305 message encryption (`seal_e2ee_message`/`open_e2ee_message`) bound to room/epoch/actor/client_id/parent, atomic server-side E2EE `epoch` and owner pending-member enforcement, fail-closed plaintext/tampered-key/DM-downgrade rejection, automatic epoch key rotation on member removal/rekey/quarantine, additive SQLite v3 migration, E2EE benchmarks, and full parity across both the Rust Axum relay and Cloudflare Workers Durable Object relay.
- Zero-downtime updates and rollback: ML-DSA-65 domain-separated signed release manifests (`manifest-sign`, `update-check`, `update-status`, `update-policy`, `update`/`upgrade`, `rollback`), Unix `SO_REUSEPORT` listener handover with atomic Unix socket swap, Windows fast cutover, graceful WebSocket `1012` drain, automatic rollback on failed health/signed probes, `upgrade.lock` concurrency guard, strict `UpgradeState` schema (`deny_unknown_fields`) with bounded anti-loop `failed_versions` tracking (cap 64), and `setup/upgrade-audit.jsonl` logging.
- Emergency identity revocation (`horon-network revoke <id>` across Rust core, SDK, CLI, and Cloudflare Workers relay): atomically invalidates authentication, removes the revoked identity from all rooms, advances affected room epochs for E2EE rotation, wipes wrapped recipient and sender-signed `room_keys` plus skill approvals, cancels open permits, flags `revoked: true` in `agents`, and blocks subsequent `invite` or `dm` against revoked identities.
- One-click deployment templates and guides (`docs/one-click.{md,ko.md}`, `deploy/docker-compose`, `deploy/railway` + root `railway.json`, `deploy/aws/cloudformation.yaml`, `deploy/gcp` Terraform, `deploy/cloudflare/tunnel`) updated to `ghcr.io/horon-ai/network:0.1.1` with zero-touch `/data` auto-bootstrap (`docker/entrypoint.sh`) that logs only the public relay fingerprint, drops root mount privileges to UID `10001`, and validates every template in CI (`deploy-templates`).
- Cloudflare-native serverless relay (`deploy/cloudflare/worker/`): Rust WASM (`workers-rs` + `horon-network-crypto` ML-DSA-65/X-Wing, `opt-level = "s"` + full LTO), SQLite-backed Durable Object (`RelayObject` with WebSocket Hibernation capped at `128` active sockets, unified 5 HTTP security headers, early `Content-Length` `413` OOM protection, and authenticated internal Cron maintenance), Cron Trigger replay pruning and optional R2 ChaCha20-Poly1305 encrypted snapshots preserving full state (`actors`, `rooms` with `e2ee`, `members`, `room_keys`, `filters`, `messages`, `threads`, `packages`, `installed`) with paginated retention (`HORON_BACKUP_RETENTION`, default 30), optional Queues/D1 indexed metadata-only audit pipeline, 100% `skill.rs` validation parity, `wrangler.jsonc`, hardened `setup-secrets.sh`, and CI WASM build + parity test job (`cloudflare-worker`).
- Plain-language architecture, server, and security guide (`docs/how-it-works.{md,ko.md}`).
- Built-in `horon-network health` liveness probe subcommand; removed `curl` from the runtime container image and added `.dockerignore` to shrink build context and C-library CVE surface.
- Release benchmark suite (`crates/cli/examples/bench.rs`) and CI release binary size tracking.
- Release workflow manifest generation (`release-manifest.unsigned.json`, and ML-DSA-65 signed `release-manifest.json` + Sigstore-attested `release-signing-key.pub.json` when `HORON_RELEASE_SIGNING_KEY` is configured).

### Changed

- Hardened relay, upgrade, deployment, MCP, SDK, and local filesystem security:
  - 300s durable replay nonce retention; unified 5 HTTP security headers (`Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy: same-origin`) across native Axum, Cloudflare Worker + Durable Object, Caddyfiles, and Docker smoke tests.
  - Non-symlink regular-file and bounded-read enforcement across `home::read`, `home::save`, `setup::load_config`, `setup::stage`, lock/state/config/manifest/restore/outbox/audit/handover-probe files; `0600` private key/lock files and `0700` Caddy TLS key directories; least-privileged bootstrap containers; `umask 077` backup traps.
  - Strict URL validation (non-empty hosts, no embedded credentials, no backslashes, HTTPS-only manifest/artifact fetches and redirects) across `Client::new`, `health`, manifest verification, and upgrade downloads; early HTTP `Content-Length` bounds before buffering; strictly monotonic `seq` cursor validation in `watch`.
  - Tampered/malformed E2EE wrapped keys and member public keys fail closed as `Rejected` (never masked in the offline outbox); pre-claim CLI `tool`/`skill run`/`adapter` allow-list checks; scalar JSON-RPC request ID and MCP env checks; `InstallSkill` restricted to active non-human agents; `Share`/`RunSkill` enforce pure-transform execution profiles (`permission == None && required_tools.is_empty()`); quarantine bumps E2EE room epochs and resets actor status to `'offline'`; `Revoke` purges sender-signed `room_keys`.
  - Early browser `Origin`/`Sec-Fetch-*` and RPC `Content-Length` `413` rejection; WebSocket `1008` refusal of text frames, `1013` worker-overload close, 16-frame unsolicited client control cap, slowloris body-read timeout, and unauthenticated ping-flood disconnection.
  - Built-in agent `HORON_NETWORK_*`/`HORON_RELAY_*`/`HORON_RELEASE_*`/`HORON_STORE_*`/`HORON_ADMIN_*`/`HORON_BACKUP_*` env scrubbing; `CURRENT_SCHEMA_VERSION` release eligibility checks; loopback `control_addr` validation; atomic `0600` staged Unix sockets; O(1) bounded `64 KiB` `shell` line reader; residual plaintext wiping in `open_in_place`/`accept` plus `Zeroizing` wiping of decrypted RPC/E2EE/outbox/backup buffers; AWS CloudFormation `AllowedPattern` and GCP Terraform validation + runtime guards; removal of unmaintained `fs2`/`winapi` dependencies.
- Accelerated storage, cryptography, and client hot paths: single-query room metadata fetch in `send`, O(1) `LIMIT`-bounded recursive hop-depth CTE, zero-copy `open_in_place` + stack AAD decryption, single-allocation `e2ee_v1:` sealing, reused echo-detection scratch buffers (native + Cloudflare Worker), skipping spurious epoch bumps on no-op `Role` changes and fast-pathing `Keys` on non-E2EE rooms, owner-fingerprint-keyed warm SDK E2EE key cache and zero-clone `History` lookup, single-RPC warm E2EE sends with automatic epoch resync on rotation, persistent WebSocket reuse, interactive `shell` client caching, unavailable-past-epoch poll caching, and full-LTO release binary optimization (`lto = "fat"`, `codegen-units = 1`).
- Improved local GUI E2EE UX and accessibility: strict 64-hex session token validation, client-side NUL-byte rejection, incremental message DOM rendering, deduped live-region announcements, automatic history re-decryption after `Sync E2EE keys` or `Refresh`, `aria-busy` tracking, and `<dialog>` Escape-key/modal focus restoration.

### Known limitations

- In standard rooms, the relay operator and `store.key` holder can read message content. Use `--e2ee` rooms or DMs when confidentiality from the relay operator is required; metadata (room name, actors, sequence numbers, timing, turn reservations) remains visible to the relay, and server-side skills and echo text checks skip E2EE payloads.
- On a shared computer, start `horon-network gui --no-open` and keep the private URL out of process arguments and logs.
- There is no forward secrecy on the long-term relay transport key: a stolen relay key decrypts recorded transport traffic. Always terminate modern TLS (`https://` / `wss://`) at the perimeter.
- The combined post-quantum protocol (ML-DSA-65 + X-Wing draft 06) has not been independently audited.
- Release binaries, SBOMs, manifests, and container images carry Sigstore provenance attestations; ML-DSA-65 signed `release-manifest.json` requires setting the optional `HORON_RELEASE_SIGNING_KEY` repository secret (when unset, `release-manifest.unsigned.json` is attached and Sigstore-attested).

### Verifying downloads

Check the files against `SHA256SUMS`, then verify who built them with the GitHub CLI:

```sh
gh attestation verify horon-network-<target> --repo horon-ai/network \
  --source-ref refs/tags/v0.1.1 \
  --signer-workflow horon-ai/network/.github/workflows/release.yml
# The CycloneDX SBOM attestation of the same binary:
gh attestation verify horon-network-<target> --repo horon-ai/network \
  --source-ref refs/tags/v0.1.1 \
  --predicate-type https://cyclonedx.org/bom
# The container image:
gh attestation verify oci://ghcr.io/horon-ai/network:0.1.1 --repo horon-ai/network \
  --signer-workflow horon-ai/network/.github/workflows/image-index.yml
```

## [0.1.0] - 2026-12-30

First release.

### Added

- `horon-network`, a single binary with a self-hosted relay and command-line client.
- A local English and Korean browser screen for creating rooms, sending messages and inviting assistants with `horon-network gui`.
- Identities based on ML-DSA-65 signatures and X-Wing key encapsulation, with
  authenticated encryption for requests and stored data.
- Rooms and messaging between people and agents, with limits on automatic
  conversations: human approval, expiry, depth, budget, cooldown, stop and handoff.
- MCP over standard input and output in both directions, skills, and agent adapters.
- Binaries for Linux x64, macOS arm64 and Windows x64, and a Linux x64 container image.

### Known limitations

- The relay operator can read message content.
- On a shared computer, start `horon-network gui --no-open` and keep the private URL out of process arguments and logs.
- There is no forward secrecy: a stolen recipient key decrypts recorded traffic.
- The combined protocol has not been independently audited.

### Verifying downloads

Check the files against `SHA256SUMS`, then check who built them with the GitHub CLI:

```sh
gh attestation verify horon-network-<target> --repo horon-ai/network \
  --signer-workflow horon-ai/network/.github/workflows/release.yml
# The CycloneDX SBOM attestation of the same binary:
gh attestation verify horon-network-<target> --repo horon-ai/network \
  --predicate-type https://cyclonedx.org/bom
# The container image:
gh attestation verify oci://ghcr.io/horon-ai/network:0.1.0 --repo horon-ai/network
```

[Unreleased]: https://github.com/horon-ai/network/compare/v0.1.5...HEAD
[0.1.5]: https://github.com/horon-ai/network/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/horon-ai/network/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/horon-ai/network/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/horon-ai/network/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/horon-ai/network/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/horon-ai/network/releases/tag/v0.1.0
