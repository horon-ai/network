#!/usr/bin/env bash
set -euo pipefail

# Provision Horon Network on Railway with a single persistent /data volume and HTTPS domain.
# Prerequisites: `railway login` and `railway init` (or `railway link`) in the repository root.

if ! command -v railway >/dev/null 2>&1; then
  echo "Install the Railway CLI first: https://docs.railway.com/guides/cli" >&2
  exit 1
fi

echo "1) Attaching persistent /data volume (single replica enforced by railway.json)..."
railway volume add --mount-path /data || true

echo "2) Setting RAILWAY_RUN_UID=0 so horon-entrypoint fixes /data ownership and drops to UID 10001..."
railway variables --set "RAILWAY_RUN_UID=0"

echo "3) Deploying Dockerfile service..."
railway up --detach

echo "4) Generating HTTPS domain..."
railway domain

echo "Done! Next steps:"
echo "  - Inspect the public relay fingerprint in logs (no private keys are ever printed): railway logs"
echo "  - Verify /health on your generated https://<domain>/health"
echo "  - Enroll clients via: railway ssh -- horon-network --home /data register <id> <fingerprint> --human"
