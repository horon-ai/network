# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Zero-downtime updates and rollback: ML-DSA-65 domain-separated signed release manifests (`manifest-sign`, `update-check`, `update-status`, `update-policy`, `update`/`upgrade`, `rollback`), Unix `SO_REUSEPORT` listener handover with atomic Unix socket swap, Windows fast cutover, graceful WebSocket `1012` drain, automatic rollback on failed health/signed probes, `upgrade.lock` concurrency guard, anti-loop `failed_versions` tracking, and `setup/upgrade-audit.jsonl` logging.
- One-click deployment templates and docs (`docs/one-click.{md,ko.md}`, `deploy/docker-compose`, `deploy/railway` + root `railway.json`, `deploy/aws/cloudformation.yaml`, `deploy/gcp` Terraform, `deploy/cloudflare/tunnel`) with zero-touch `/data` auto-bootstrap (`docker/entrypoint.sh`) that logs only the public relay fingerprint, drops root mount privileges to UID `10001`, and validates every template in CI (`deploy-templates`).
- Cloudflare-native serverless relay (`deploy/cloudflare/worker/`): Rust WASM (`workers-rs` + `horon-network-crypto` ML-DSA-65/X-Wing, `opt-level = "s"` + full LTO), SQLite-backed Durable Object (`RelayObject` with WebSocket Hibernation, early `Content-Length` `413` OOM protection, and authenticated internal Cron maintenance), Cron Trigger replay pruning and optional R2 ChaCha20-Poly1305 encrypted snapshots with automatic retention (`HORON_BACKUP_RETENTION`, default 30), optional Queues/D1 indexed metadata-only audit pipeline, `wrangler.jsonc`, `setup-secrets.sh`, and CI WASM build + parity test job (`cloudflare-worker`).
- Emergency identity revocation (`horon-network revoke <id>` across Rust core, SDK, CLI, and Cloudflare Workers relay): atomically invalidates authentication, removes the revoked identity from all rooms, advances affected room epochs for E2EE rotation, wipes wrapped keys and skill approvals, cancels open permits, flags `revoked: true` in `agents`, and blocks subsequent `invite` or `dm` against revoked identities.
- Hardened zero-downtime update checks: enforce `failed_versions` anti-loop refusal on `update` unless `--force`, reject embedded credentials in manifest/artifact URLs and redirects, and require non-symlink owner-only (`0600`) release signing keys in `manifest-sign`.
- Post-quantum End-to-End Encrypted (E2EE) rooms and direct messages (`create <room> --e2ee`, `dm <peer> --e2ee`, `keys`, `sync-keys`, plus browser GUI E2EE toggle, badge, and 1-click key sync): domain-separated X-Wing + ML-DSA-65 room epoch key wrapping (`wrap_room_key`/`unwrap_room_key`), client-side ChaCha20-Poly1305 message encryption (`seal_e2ee_message`/`open_e2ee_message`) bound to room/epoch/actor/client_id/parent, fail-closed plaintext and DM downgrade rejection, automatic epoch key rotation on member removal/rekey, additive SQLite v3 migration, E2EE benchmarks, and full parity across both the Rust Axum relay and Cloudflare Workers Durable Object relay.
- Plain-language architecture, server, and security guide (`docs/how-it-works.{md,ko.md}`).
- Built-in `horon-network health` liveness probe subcommand; removed `curl` from the runtime container image to shrink image size and C-library CVE surface.
- Release benchmark suite (`crates/cli/examples/bench.rs`) and CI release binary size tracking.
- Release workflow manifest generation (`release-manifest.unsigned.json`, and signed `release-manifest.json` when `HORON_RELEASE_SIGNING_KEY` is configured).

### Changed

- Hardened relay and local key security: 300s replay nonce retention, stricter input validation (including authority credential and backslash filtering on endpoints, manifests, and message links), early browser `Origin`/`Sec-Fetch-*` rejection, slowloris body-read timeout, unauthenticated WebSocket ping-flood disconnection, built-in agent `HORON_RELAY_*`/`HORON_RELEASE_*` env scrubbing and non-empty `omo` session ID validation, symlink-safe upgrade audit log append, security response headers, regular-file/`0600`/`Zeroizing` local key verification, and removal of unmaintained `fs2`/`winapi` dependencies.
- Accelerated SQLite storage (including single-query room metadata fetch in `send`), post-quantum request/accept and zero-copy E2EE message seal/open hot paths, persistent WebSocket connection reuse, interactive `shell` client caching, E2EE unavailable-past-epoch poll caching, and full-LTO release binary optimization (`lto = "fat"`, `codegen-units = 1`).
- Improved local GUI E2EE UX and accessibility: strict 64-hex session token validation, automatic history re-decryption after `Sync E2EE keys` or `Refresh` when undecrypted messages are present, `aria-busy` status tracking, and modal focus restoration.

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

[Unreleased]: https://github.com/horon-ai/network/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/horon-ai/network/releases/tag/v0.1.0
