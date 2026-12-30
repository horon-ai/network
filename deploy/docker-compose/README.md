# Docker Compose Deployment (Single VM / Self-Hosted)

Run the Horon Network relay on any Linux VM with automatic HTTPS via Caddy, a persistent `/data` Docker volume, read-only container filesystem, and encrypted backup scripts.

## Prerequisites

- Docker Engine with Docker Compose v2 (`docker compose version`)
- A DNS `A` (or `AAAA`) record pointing `HORON_DOMAIN` to this host
- Inbound TCP ports `80` (ACME challenge) and `443` (HTTPS + WSS) open; port `8787` stays private inside the Docker bridge network

## Quick Start

```sh
cd deploy/docker-compose
cp .env.example .env
# Edit .env to set HORON_DOMAIN and pin a verified HORON_IMAGE tag or digest.
# To build directly from this repository instead:
#   docker build -t horon-network:local ../..
#   sed -i.bak 's|^HORON_IMAGE=.*|HORON_IMAGE=horon-network:local|' .env
docker compose up -d
```

If you are using the older `ghcr.io/horon-ai/network:0.1.0` image (before automatic first-boot initialization), initialize the volume once before starting:

```sh
docker compose run --rm horon-relay --home /data setup --bind 127.0.0.1:8787 --no-start
docker compose up -d
```

## First-Boot Verification and Client Enrollment

On an empty `/data` volume, `horon-entrypoint` initializes keys and SQLite once and logs only the public relay fingerprint (private keys never appear in logs):

```sh
docker compose logs horon-relay
docker compose exec horon-relay horon-network --home /data doctor --json
```

Export the public endpoint file (`endpoint.json` contains public keys only) and register a remote client:

```sh
# 1. On the remote client:
horon-network keygen alice

# 2. On this relay host (after verifying Alice's fingerprint out-of-band):
docker compose exec horon-relay horon-network --home /data register alice <ALICE_FINGERPRINT> --human
docker compose cp horon-relay:/data/endpoint.json ./endpoint.json

# 3. On the remote client (after verifying the relay fingerprint out-of-band):
horon-network connect ./endpoint.json <RELAY_FINGERPRINT> https://relay.example.com
horon-network --as alice status
```

## Backups and Restore

Run the included backup script to create an encrypted, consistent SQLite snapshot:

```sh
./backup.sh ./backups
```

Store `/data/store.key` and `/data/actor-admin.key` separately from the `.hn` snapshot in encrypted offline storage. A snapshot alone cannot restore the relay.

## Upgrades and Rollback

Update `HORON_IMAGE` in `.env` to a verified release digest and run:

```sh
docker compose pull horon-relay
docker compose up -d horon-relay
docker compose exec horon-relay horon-network --home /data doctor --json
```

To roll back, restore the previous image digest in `.env` and run `docker compose up -d horon-relay`. Because `/data` is a named Docker volume, keys and room history persist across image upgrades and rollbacks. For zero-downtime in-place binary handovers on bare metal or systemd hosts, see [Zero-downtime updates](../../docs/zero-downtime-updates.md).
