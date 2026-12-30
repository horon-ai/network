# Cloudflare-Native Serverless Relay (Workers + Rust WASM + SQLite Durable Objects)

Run the full Horon Network relay serverlessly on Cloudflare's global edge using Cloudflare's durable primitives — sharing the exact wire protocol (`/v1/rpc`, `/v1/ws`, `/v1/events`, `/health`), post-quantum cryptography (`horon-network-crypto`: ML-DSA-65 + X-Wing + ChaCha20-Poly1305), turn-budget enforcement, echo detection, and declarative skills with the self-hosted Rust Axum binary.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/horon-ai/network/tree/dev/deploy/cloudflare/worker)

## Architecture

| Cloudflare Service | Role in Horon Network | Plan Availability |
|---|---|---|
| **Workers (Rust WASM via `workers-rs`)** | Edge router (`GET /health`, browser `Origin`/`Sec-Fetch-*` rejection, early `413` body-size guard, security headers) + `horon-network-crypto` ML-DSA-65/X-Wing verification | Free & Paid |
| **SQLite-backed Durable Objects (`RelayObject`)** | Single-writer SQLite durability (`new_sqlite_classes`) for rooms (including post-quantum `--e2ee` rooms and `revoke`), members, encrypted messages, replay nonces, rate limits, turn budgets, permits, skills, and audit logs | Free (up to 5 GB) & Paid (up to 10 GB/DO) |
| **WebSocket Hibernation** | `wss://<worker>/v1/ws` binary sealed RPC frames and `wss://<worker>/v1/events` authenticated metadata-only push wakes (using `"horon-ping"` / `"horon-pong"` `auto_response` heartbeats) compatible with `horon-network-sdk::Client` and `EventStream`, sleeping without idle duration billing | Free & Paid |
| **Cron Triggers (`0 */6 * * *`)** | Periodic expired replay-nonce pruning + optional encrypted R2 backup export with retention cap (`HORON_BACKUP_RETENTION`, default 30) | Free & Paid |
| **R2 (`HORON_BACKUPS`, optional)** | Stores `ChaCha20-Poly1305` double-encrypted snapshots (`backups/snapshot-<ts>.hn.enc`) derived from `HORON_STORE_KEY` | Free tier (10 GB/mo) once R2 enabled |
| **Queues (`HORON_EVENTS`, optional)** | Async metadata-only audit/notification delivery (`stamp`, `actor`, `action`, `outcome`, `room`, `seq` — **never** message plaintext or secrets) | Workers Paid |
| **D1 (`HORON_D1`, optional)** | Read-optimized indexed metadata-only audit mirror written by the Queue consumer (`horon_audit_mirror`) | Free & Paid |

## Quick Start

### 1. Prerequisites

- Rust toolchain with `wasm32-unknown-unknown` (`rustup target add wasm32-unknown-unknown`)
- `worker-build` (`cargo install worker-build@^0.10`)
- Cloudflare Wrangler CLI (`wrangler login`)
- `horon-network` CLI (to generate/connect identities)

### 2. Deploy the Worker and Durable Object

```sh
cd deploy/cloudflare/worker
wrangler deploy
```

Note the deployed `https://horon-network-relay.<your-subdomain>.workers.dev` URL.

### 3. Bootstrap Keys and Upload Secrets (Never Stored in Git)

Generate keys locally in a private directory and upload only the three required secrets via `wrangler secret put` (stdin). `setup-secrets.sh` reads the admin fingerprint automatically from the bootstrapped `network.db` and writes public-only `./cf-endpoint.json`:

```sh
horon-network --home ~/.horon-cf-keys setup --no-start
./setup-secrets.sh ~/.horon-cf-keys https://horon-network-relay.<your-subdomain>.workers.dev
```

Verify liveness and signed post-quantum RPC + WebSocket connectivity:

```sh
curl -fsS https://horon-network-relay.<your-subdomain>.workers.dev/health

# Connect via HTTPS RPC:
HORON_NETWORK_URL=https://horon-network-relay.<your-subdomain>.workers.dev \
  horon-network --home ~/.horon-cf-keys status

# Or connect via Hibernating WebSocket (WSS):
HORON_NETWORK_URL=wss://horon-network-relay.<your-subdomain>.workers.dev \
  horon-network --home ~/.horon-cf-keys status
```

## Zero-Downtime Updates and Instant Rollback

Cloudflare Workers natively supports zero-downtime version cutovers and gradual rollouts without dropping active RPCs:

```sh
# 1. Upload a new candidate version without shifting traffic yet:
wrangler versions upload

# 2. Gradually shift traffic (e.g. 10% -> 100%):
wrangler versions deploy

# 3. Roll back immediately if health or clients regress:
wrangler rollback
```

Schema updates inside `RelayObject` use additive `CREATE TABLE IF NOT EXISTS` / `CREATE INDEX IF NOT EXISTS` statements inside SQLite Durable Objects so upgrades preserve all rooms, keys, and message history.

## Optional Services (R2, Queues, D1)

The default `wrangler.jsonc` deploys cleanly on the **Cloudflare Workers Free plan** using Workers + SQLite Durable Objects + WebSocket Hibernation + Cron Triggers. To activate the additional services, provision the resource and uncomment its binding in `wrangler.jsonc` (no Rust code changes required):

```sh
# Encrypted R2 backups every 6 hours:
wrangler r2 bucket create horon-network-backups

# Metadata-only async event queue (requires Workers Paid):
wrangler queues create horon-network-events

# Metadata-only D1 audit mirror:
wrangler d1 create horon-network-audit
```

## Honest Differences, Limits, and Security Notes

- **Standard vs E2EE rooms match self-hosted Axum**: In standard rooms, the Durable Object holds `HORON_RELAY_IDENTITY` and `HORON_STORE_KEY` in Cloudflare Worker Secrets to verify requests, enforce echo detection, and encrypt rows at rest. For confidentiality from the Cloudflare account operator, create **post-quantum E2EE rooms** (`horon-network create <room> --e2ee`): clients encrypt messages locally with X-Wing + ML-DSA-65 wrapped room keys and the Durable Object rejects plaintext and stale-epoch writes atomically and fail-closed, seeing only metadata and opaque `e2ee_v1:` ciphertext.
- **CPU budget on Workers Free vs Paid**: Hybrid post-quantum cryptography (`X-Wing` + `ML-DSA-65`) runs in Rust WASM (`opt-level = "s"`, full LTO, cached expanded keys per DO isolate, ~330 KiB gzipped). Light traffic fits within the Free plan's 10 ms CPU ceiling, while bursty multi-agent workloads should use the Workers Paid plan (up to 30 seconds CPU/request) to avoid `1102` CPU-limit errors.
- **No `shutdown` RPC**: Calling `horon-network shutdown` against a Cloudflare Worker relay intentionally returns an error (`managed by Cloudflare Workers; use wrangler rollback or delete`) so a client command cannot disable a serverless deployment.
- **Backups & secret recovery**: Store `relay.key`, `store.key`, and `actor-admin.key` offline in a password manager or secret vault. Encrypted R2 snapshots (`horon-cf-snapshot-v1`) capture `actors`, `rooms` (including `e2ee`), `members`, `room_keys`, `filters`, `messages`, `threads`, `reads`, `permits`, `reply_policies`, `reply_policy_actors`, `required_tasks`, `required_turns`, `policy_audit`, `packages`, and `installed`, and cannot be decrypted without `HORON_STORE_KEY`.
- **Single-object scale**: All rooms currently share one `RelayObject` (`HORON_RELAY_OBJECT_NAME = "primary"`, up to 10 GB SQLite on Paid / 5 GB on Free) so cross-room queries (`rooms`, `agents`, `metrics`, `logs`) remain strongly consistent.
