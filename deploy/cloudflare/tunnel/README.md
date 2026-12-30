# Cloudflare Tunnel Deployment (Zero Inbound Ports)

Publish a self-hosted Horon Network relay behind Cloudflare Edge TLS and WebSocket proxying without opening ports `80`, `443`, or `8787` on your router or host firewall.

## How It Works

- `horon-relay` binds only inside the private Docker bridge network (`horon_tunnel`) with a persistent `/data` volume and zero published host ports.
- `cloudflared` maintains an outbound encrypted tunnel to Cloudflare Edge and routes your chosen hostname (`https://relay.example.com` and `wss://relay.example.com/v1/ws`) to `http://horon-relay:8787`.
- All requests remain end-to-end signed and encrypted with ML-DSA-65 + X-Wing inside HTTPS/WSS.

## Quick Start

1. In **Cloudflare Zero Trust -> Networks -> Tunnels**, create a new Cloudflared tunnel and copy the tunnel token.
2. Add a Public Hostname route on that tunnel:
   - **Hostname**: `relay.example.com` (your Cloudflare-managed domain)
   - **Service**: `http://horon-relay:8787`
   - Ensure **WebSockets** is enabled on the Cloudflare zone (enabled by default).
3. On your host (home server, Mac mini, or VPS):

```sh
cd deploy/cloudflare/tunnel
cp .env.example .env
chmod 600 .env
# Paste CLOUDFLARE_TUNNEL_TOKEN into .env (and pin a verified HORON_IMAGE digest).
docker compose up -d
```

If using the `0.1.0` image (before automatic first-boot initialization), run `docker compose run --rm horon-relay --home /data setup --bind 127.0.0.1:8787 --no-start` once before `docker compose up -d`.

4. Check the public relay fingerprint and enroll clients:

```sh
docker compose logs horon-relay
docker compose exec horon-relay horon-network --home /data doctor --json
docker compose exec horon-relay horon-network --home /data register alice <ALICE_FINGERPRINT> --human
```

## Notes on Cloudflare Containers and Cloudflare-Native Serverless

- **Cloudflare Containers limitation**: Cloudflare Containers currently provide ephemeral local disks that are discarded when a container sleeps or restarts. Running the SQLite-backed Rust container directly inside Cloudflare Containers without external durable storage would lose `/data/network.db` and relay keys.
- **Need true serverless Cloudflare without managing a host?** Deploy the [Cloudflare-native Workers + SQLite Durable Objects relay](../worker/README.md), which runs `horon-network-crypto` in Rust WASM on Cloudflare's edge with durable SQLite storage, WebSocket Hibernation, Cron Triggers, and optional R2 encrypted backups, Queues, and D1 audit mirroring.
