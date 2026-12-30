---
title: Zero-downtime updates
---
# Zero-downtime updates and rollback

[Operator guide](index.html) · [Integrations](integrations.html) · [Rust API](api/) · [Security](https://github.com/horon-ai/network/blob/dev/SECURITY.md)

Horon Network supports signed, integrity-checked upgrades that replace a running relay without dropping active messages or sessions, and automatically roll back to the previous binary if the new version fails readiness checks.

## How it works

1. **Signed release manifest**: Every release manifest carries its SemVer `version`, supported wire `protocol` range (`min`..`max`), minimum SQLite schema version, and per-target HTTPS URL, byte length, and lowercase SHA-256 digest. Signatures use ML-DSA-65 under the dedicated domain context `horon-network/v1/release-manifest` and are verified against an operator-pinned public key.
2. **Exclusive lock and staging**: `horon-network update` (alias `upgrade`) acquires a non-blocking exclusive `home/upgrade.lock` so concurrent updates or rollbacks cannot overlap. The replacement artifact is streamed over HTTPS (rejecting HTTP downgrades and more than 5 redirects) or read from `--artifact`, verified for exact size and SHA-256, and atomically installed into `home/bin/horon-network` while preserving the prior verified binary at `home/setup/previous`.
3. **Listener handover and verification**:
   - **macOS and Linux (`handover` mode)**: The running relay binds with `SO_REUSEPORT` (while still rejecting unauthorized non-handover binds on occupied ports) and exposes a private loopback control listener recorded in `home/daemon-state.json` (including `schema_version`). During handover, the replacement binary starts with `--handover` on the exact same public TCP address (and atomically swaps any Unix socket path), opens the shared SQLite WAL database (`busy_timeout = 5s`), and passes both `GET /health` (`ok: true`, matching PID, compatible protocol range, `schema_version`) and a post-quantum signed `Action::Status` probe (enforcing `status["schema_version"] >= db_schema` on schema v4+ databases) over its private control listener before the old daemon is touched.
   - **Windows (`cutover` mode)**: After verifying and staging the new executable, the orchestrator drains the previous daemon via its private control listener, launches the replacement executable, and verifies both `/health` and a signed `Action::Status` probe (including `schema_version` compatibility).
4. **Graceful drain, bot service restart, and transparent client continuity**: Once the replacement passes signed verification, the orchestrator sends a signed `Action::Shutdown` exclusively to the old daemon's private control listener. The old daemon sets `draining: true` (`/health` returns `503`), finishes in-flight HTTP requests, sends RFC 6455 WebSocket `Close(1012 Service Restart)` to active sockets, and exits. SDK clients automatically retry idempotent reads and `Send` actions (pinned with a stable client ID and deduplicated atomically in SQLite, including SIV-deterministic E2EE ciphertexts) across the transition, while offline sends queue in the encrypted outbox. On non-`--offline` macOS and Linux updates/rollbacks where `bot-daemon.lock` is held by an active managed OS bot service, the orchestrator also restarts that service onto the new binary and reports the result under `bot_service` (offline, foreground, and Windows runs emit an advisory note instead).
5. **Automatic rollback and anti-loop protection**: If the replacement binary fails to start, exits early, advertises an incompatible protocol or older/missing `schema_version` on a v4+ database, or fails `/health` or signed `Action::Status`, the orchestrator kills the candidate, restores `home/setup/previous` onto `home/bin/horon-network`, records the failed version in `home/setup/upgrade-state.json` (`failed_versions`), appends an `upgrade_rolled_back` entry to `home/setup/upgrade-audit.jsonl`, and leaves the original daemon serving uninterrupted (or restarts the previous binary on Windows). Automatic updates skip versions listed in `failed_versions` to prevent upgrade loops.

## Commands

### Check for a signed update

```sh
horon-network update-check \
  --manifest https://github.com/horon-ai/network/releases/latest/download/release-manifest.json \
  --signer ./release-signing-key.pub.json
```

### Apply a zero-downtime update

```sh
# From a signed HTTPS release manifest
horon-network update \
  --manifest https://github.com/horon-ai/network/releases/latest/download/release-manifest.json \
  --signer ./release-signing-key.pub.json

# Air-gapped: verify against a signed manifest using a locally downloaded artifact
horon-network upgrade \
  --manifest ./release-manifest.json \
  --signer ./release-signing-key.pub.json \
  --artifact ./horon-network-aarch64-apple-darwin

# Positional local checksum update (live handover on schema v4+ DBs, or offline on pre-v4 DBs;
# offline/stopped updates on schema v4+ DBs require a verified --manifest with min_schema_version >= 4)
horon-network update ./horon-network <64-hex-sha256>
```

Pass `--offline` to replace the binary without touching a running daemon, `--drain-secs 30` to bound graceful drain time, `--health-secs 15` to bound startup verification, `--allow-downgrade` to explicitly install an older SemVer release, or `--force` to perform a live restart drill with the same version.

### Roll back to the previous verified binary

```sh
horon-network rollback
```

`rollback` verifies that `home/setup/previous` still matches `home/setup/manifest.json` and runs the same live handover and readiness verification back to the previous executable.

### Inspect live daemon and upgrade status

```sh
horon-network update-status --json
```

Reports the current binary version, target triple, supported protocol range, live daemon PID and control listener, installed and rollback binary digests, configured update policy, `failed_versions`, and the last 20 upgrade/rollback transitions.

### Configure optional automatic checking

Automatic network checks are **disabled by default**. To enable periodic manifest verification (and optional automatic handover):

```sh
horon-network update-policy \
  --enable \
  --manifest-url https://github.com/horon-ai/network/releases/latest/download/release-manifest.json \
  --signer ./release-signing-key.pub.json \
  --interval-secs 3600 \
  --auto-apply false
```

Disable it at any time with `horon-network update-policy --disable`.

### Sign a release manifest

Release pipelines and private operators can sign an unsigned manifest with an ML-DSA-65 identity key and export the public key for pinning:

```sh
horon-network manifest-sign release-manifest.unsigned.json \
  --key ./release-signing.key \
  --output release-manifest.json \
  --public-out release-signing-key.pub.json
```

## Configuration and audit files

### `home/update-policy.json`

```json
{
  "enabled": true,
  "manifest_url": "https://github.com/horon-ai/network/releases/latest/download/release-manifest.json",
  "signer": {
    "signing": "<base64-ml-dsa-65-public-key>",
    "kem": "<base64-x-wing-public-key>"
  },
  "check_interval_secs": 3600,
  "auto_apply": false,
  "drain_timeout_secs": 30,
  "health_timeout_secs": 15
}
```

### `home/setup/upgrade-audit.jsonl`

Every upgrade or rollback appends newline-delimited JSON records containing `timestamp`, `event` (`upgrade_started`, `upgrade_completed`, `upgrade_rolled_back`, `rollback_started`, `rollback_completed`), `from_version`, `to_version`, `old_pid`, `new_pid`, `sha256`, `outcome`, and `detail`.

## Platform matrix and limits

| Platform | Handover mechanism | Overlap window | Automatic rollback |
|---|---|---|---|
| Linux x64 / arm64 | `SO_REUSEPORT` TCP + atomic Unix socket swap | Zero-gap overlap before old drain | Old PID stays alive untouched |
| macOS arm64 / x64 | `SO_REUSEPORT` TCP + atomic Unix socket swap | Zero-gap overlap before old drain | Old PID stays alive untouched |
| Windows x64 | Drain old, launch new, signed health probe | Brief cutover covered by SDK retries | Restores `setup/previous.exe` and restarts |

- **Schema compatibility and v4 downgrade/rollback guard**: Forward-only additive SQLite migrations (`PRAGMA user_version`) keep older and newer binaries compatible during the overlap window. Breaking schema changes increment `min_schema_version` (schema v4 rebuilds `permits` with `attempt`/`required` columns and adds reply-policy/required-reply tables). On a v4+ database:
  - `update` (even with `--allow-downgrade`) fails closed before downloading or staging if a signed manifest declares `min_schema_version < db_schema`.
  - Positional `update PATH SHA256` works for live zero-downtime handover (where the live probe verifies `schema_version`) and pre-v4 databases, whereas offline (`--offline`) or stopped-daemon updates on schema v4+ databases fail closed and require a verified `--manifest` (`min_schema_version >= 4`) to prevent accidental v4→v3 downgrades.
  - Live handover and live `rollback` verify `status["schema_version"] >= db_schema` from the candidate's signed `Action::Status` response before stopping the live v4 daemon, terminating any pre-v4 candidate while keeping the active daemon intact.
  - Stopped or `--offline` `rollback` requires `UpgradeState.previous_schema_version >= db_schema` (bound to the installed binary's SHA-256 digest) and fails closed before swapping binaries if the prior binary's schema support is unknown or `< 4`. To downgrade from schema v4 to v0.1.2 or earlier, restore from a pre-v4 backup offline.
- **Supervisors (`systemd` / `launchd` / Docker)**: When running under an external supervisor that tracks the foreground PID of `serve`, use container rolling replacement or `--offline` plus supervisor reload rather than detaching a child daemon inside the same container PID namespace.
