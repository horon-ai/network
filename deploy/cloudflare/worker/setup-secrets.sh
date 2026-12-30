#!/usr/bin/env bash
set -euo pipefail

# Push Horon Network Cloudflare Worker secrets via stdin (never CLI arguments or git).
#
# Usage:
#   ./setup-secrets.sh <HORON_HOME> <WORKER_URL> [extra wrangler args...]
#
# Example:
#   horon-network --home ~/.horon-cf-keys setup --no-start
#   ./setup-secrets.sh ~/.horon-cf-keys https://horon-network-relay.<subdomain>.workers.dev

if [ "$#" -lt 2 ]; then
  echo "Usage: $0 <HORON_HOME> <WORKER_URL> [extra wrangler args...]" >&2
  exit 1
fi

HOME_DIR="$1"
WORKER_URL="${2%/}"
shift 2

if ! grep -Eq '^https://[^/@\?#[:space:]\\]+(/[^?#[:space:]\\]*)?$' <<< "$WORKER_URL"; then
  echo "Invalid WORKER_URL: must be an HTTPS URL without embedded credentials, backslashes, query, or fragment." >&2
  exit 1
fi

if [ -L "$HOME_DIR" ] || [ ! -d "$HOME_DIR" ]; then
  echo "HORON_HOME '${HOME_DIR}' must be an existing non-symlink directory." >&2
  exit 1
fi

for cmd in wrangler jq python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Missing required tool: $cmd" >&2
    exit 1
  fi
done

for required in relay.key store.key endpoint.json; do
  if [ -L "${HOME_DIR}/${required}" ] || [ ! -f "${HOME_DIR}/${required}" ]; then
    echo "Missing regular file ${HOME_DIR}/${required}. Initialize first with: horon-network --home \"${HOME_DIR}\" setup --no-start" >&2
    exit 1
  fi
done

ADMIN_FP="${HORON_ADMIN_FINGERPRINT:-}"
if [ -z "$ADMIN_FP" ] && [ ! -L "${HOME_DIR}/network.db" ] && [ -f "${HOME_DIR}/network.db" ]; then
  ADMIN_FP="$(python3 -c '
import pathlib, sqlite3, sys
uri = pathlib.Path(sys.argv[1]).resolve().as_uri() + "?mode=ro"
conn = sqlite3.connect(uri, uri=True)
row = conn.execute("SELECT fingerprint FROM actors WHERE id = ?", ("admin",)).fetchone()
print(row[0] if row else "")
' "${HOME_DIR}/network.db")"
fi

if ! grep -Eq '^[0-9a-f]{64}$' <<< "$ADMIN_FP"; then
  echo "Set HORON_ADMIN_FINGERPRINT=<64-hex> or run \`horon-network --home \"${HOME_DIR}\" setup --no-start\` first." >&2
  exit 1
fi

STORE_HEX="$(python3 -c '
import pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_bytes()
if len(raw) != 32:
    sys.exit(1)
print(raw.hex())
' "${HOME_DIR}/store.key")"

echo "1) Uploading HORON_RELAY_IDENTITY secret via stdin..."
wrangler secret put HORON_RELAY_IDENTITY "$@" < "${HOME_DIR}/relay.key"

echo "2) Uploading HORON_STORE_KEY secret via stdin..."
printf '%s' "$STORE_HEX" | wrangler secret put HORON_STORE_KEY "$@"
unset STORE_HEX

echo "3) Uploading HORON_ADMIN_FINGERPRINT secret via stdin..."
printf '%s' "$ADMIN_FP" | wrangler secret put HORON_ADMIN_FINGERPRINT "$@"

if [ -L ./cf-endpoint.json ]; then
  echo "Refusing to overwrite symlink ./cf-endpoint.json." >&2
  exit 1
fi
(
  umask 077
  jq --arg url "$WORKER_URL" '{url: $url, relay: .relay}' "${HOME_DIR}/endpoint.json" > ./cf-endpoint.json
)

echo "Done! Public endpoint written to ./cf-endpoint.json (contains public relay key only)."
echo "Next steps:"
echo "  - Deploy Worker: wrangler deploy"
echo "  - Verify health: curl -fsS ${WORKER_URL}/health"
echo "  - Test HTTPS RPC: HORON_NETWORK_URL=${WORKER_URL} horon-network --home \"${HOME_DIR}\" status"
echo "  - Test WSS: HORON_NETWORK_URL=${WORKER_URL/#https:\/\//wss://} horon-network --home \"${HOME_DIR}\" status"
