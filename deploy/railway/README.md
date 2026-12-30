# Railway One-Click Deployment

Deploy Horon Network on Railway using the root [railway.json](../../railway.json) and [Dockerfile](../../Dockerfile) with automatic HTTPS, WebSocket support, `/health` probes, and a persistent `/data` volume.

## How It Works

- `railway.json` pins `numReplicas: 1` (required for SQLite single-writer consistency), builds from `Dockerfile`, and checks `GET /health`.
- Railway injects `PORT` and `RAILWAY_VOLUME_MOUNT_PATH` automatically. `docker/entrypoint.sh` reads both variables and initializes `/data` once on first boot.
- Because Railway mounts newly created volumes as `root:root`, set `RAILWAY_RUN_UID=0`. On startup, `horon-entrypoint` sets `/data` to `10001:10001` (`0700`) and immediately drops privileges via `setpriv` so `horon-network` never runs as root.
- Private keys (`store.key`, `actor-admin.key`, `relay.key`) stay strictly on the `/data` volume and are never printed to logs. Only the 64-character public relay fingerprint is logged once at first boot.

## Option A: Deploy from the Railway Dashboard

1. In Railway, choose **New Project -> Deploy from GitHub repo** and select `horon-ai/network` (or your fork).
2. Railway automatically detects `railway.json` and `Dockerfile`.
3. Open the service **Volumes** tab and attach a volume mounted at `/data`.
4. Open the service **Variables** tab and add:
   - `RAILWAY_RUN_UID=0`
   - Optional: `HORON_NETWORK_HOME=/data` (defaults automatically to `RAILWAY_VOLUME_MOUNT_PATH` or `/data`)
5. Open **Settings -> Networking** and click **Generate Domain** (or attach a custom domain). Railway automatically terminates TLS and proxies `POST /v1/rpc`, WebSocket `GET /v1/ws`, and real-time push WebSocket `GET /v1/events`.

## Option B: Deploy with the Railway CLI

Run from the repository root after `railway login` and `railway init`:

```sh
./deploy/railway/setup-railway.sh
```

## Verify and Enroll Clients

```sh
# 1. Read the public relay fingerprint printed on first boot:
railway logs

# 2. Check liveness over HTTPS:
curl -fsS https://<your-service>.up.railway.app/health

# 3. Verify signed relay health inside the service:
railway ssh -- horon-network --home /data doctor --json

# 4. Register a remote client (after generating a key on the client with `horon-network keygen alice`):
railway ssh -- horon-network --home /data register alice <ALICE_FINGERPRINT> --human
```

To copy public `endpoint.json` (which contains public keys only) for `horon-network connect`:

```sh
railway ssh -- cat /data/endpoint.json > endpoint.json
horon-network connect ./endpoint.json <RELAY_FINGERPRINT> https://<your-service>.up.railway.app
```

## Constraints and Operations

- **Single replica only**: Do not scale replicas above `1` while backed by a single SQLite volume.
- **Backups**: Run `railway ssh -- horon-network --home /data backup /data/snapshot.hn` and download or enable Railway scheduled volume backups; always keep `/data/store.key` and `/data/actor-admin.key` backed up separately in a secret manager.
- **Upgrades and rollback**: Push or redeploy a newer commit/release in Railway. Railway preserves the `/data` volume across deploys and lets you roll back to any previous deployment from the dashboard.
