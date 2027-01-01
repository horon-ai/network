#!/usr/bin/env bash
set -euo pipefail

META_URL="http://metadata.google.internal/computeMetadata/v1/instance/attributes"
DOMAIN="$(curl -fsS -H "Metadata-Flavor: Google" "${META_URL}/horon-domain")"
IMAGE="$(curl -fsS -H "Metadata-Flavor: Google" "${META_URL}/horon-image")"
if [[ ! "$DOMAIN" =~ ^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$ ]]; then
  echo "[horon-network] Invalid horon-domain metadata value." >&2
  exit 1
fi
if [[ ! "$IMAGE" =~ ^[a-zA-Z0-9][a-zA-Z0-9._/@:-]{0,255}$ ]]; then
  echo "[horon-network] Invalid horon-image metadata value." >&2
  exit 1
fi
DATA_DEV="/dev/disk/by-id/google-horon-data"
DATA_DIR="/var/lib/horon"

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends docker.io ca-certificates
systemctl enable --now docker

for _ in $(seq 1 30); do
  [ -b "$DATA_DEV" ] && break
  sleep 2
done
if [ ! -b "$DATA_DEV" ]; then
  echo "[horon-network] Persistent disk ${DATA_DEV} not found." >&2
  exit 1
fi

if ! blkid "$DATA_DEV" >/dev/null 2>&1; then
  mkfs.ext4 -L horon-data "$DATA_DEV"
fi

mkdir -p "$DATA_DIR" /var/backups/horon /etc/horon /var/lib/caddy/data /var/lib/caddy/config
DEV_UUID="$(blkid -s UUID -o value "$DATA_DEV")"
if ! grep -q "$DEV_UUID" /etc/fstab; then
  echo "UUID=${DEV_UUID} ${DATA_DIR} ext4 defaults,nofail 0 2" >> /etc/fstab
fi
mountpoint -q "$DATA_DIR" || mount "$DATA_DIR"
chown 10001:10001 "$DATA_DIR"
chmod 700 "$DATA_DIR" /var/backups/horon /var/lib/caddy/data /var/lib/caddy/config

cat > /etc/horon/Caddyfile <<EOF
${DOMAIN} {
    header {
        Strict-Transport-Security "max-age=63072000; includeSubDomains"
        X-Content-Type-Options "nosniff"
        X-Frame-Options "DENY"
        Referrer-Policy "no-referrer"
        Cross-Origin-Resource-Policy "same-origin"
        -Server
    }
    request_body {
        max_size 260KB
    }
    @rpc {
        method POST
        path /v1/rpc
    }
    handle @rpc {
        reverse_proxy horon-relay:8787
    }
    @ws {
        method GET
        path /v1/ws
    }
    handle @ws {
        reverse_proxy horon-relay:8787
    }
    @endpoint {
        method GET
        path /v1/endpoint
    }
    handle @endpoint {
        reverse_proxy horon-relay:8787
    }
    @events {
        method GET POST
        path /v1/events
    }
    handle @events {
        reverse_proxy horon-relay:8787 {
            flush_interval -1
        }
    }
    handle {
        respond "Not found" 404
    }
}
EOF

docker network inspect horon-net >/dev/null 2>&1 || docker network create horon-net
docker pull "$IMAGE"
docker pull caddy:2.10-alpine

# Initialize /data once and log only the public relay fingerprint (never private keys).
if [ ! -f "${DATA_DIR}/endpoint.json" ]; then
  BOOTSTRAP_OUT="$(docker run --rm --user 10001:10001 --read-only --tmpfs /tmp:size=64m,noexec,nosuid --cap-drop ALL --security-opt no-new-privileges:true -v "${DATA_DIR}:/data" "$IMAGE" --home /data setup --bind 127.0.0.1:8787 --no-start --json)"
  RELAY_FP="$(printf '%s' "$BOOTSTRAP_OUT" | sed -n 's/.*"relay":"\([0-9a-f]\{64\}\)".*/\1/p')"
  echo "[horon-network] Initialized relay data disk; public relay fingerprint: ${RELAY_FP}"
fi

docker rm -f horon-relay caddy >/dev/null 2>&1 || true
docker run -d --name horon-relay --restart unless-stopped \
  --network horon-net \
  --user 10001:10001 \
  --read-only --tmpfs /tmp:size=64m,noexec,nosuid \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -v "${DATA_DIR}:/data" \
  "$IMAGE" --home /data serve --bind 0.0.0.0:8787

docker run -d --name caddy --restart unless-stopped \
  --network horon-net \
  --read-only \
  --cap-drop ALL --cap-add NET_BIND_SERVICE \
  --security-opt no-new-privileges:true \
  -p 80:80 -p 443:443 \
  -v /etc/horon/Caddyfile:/etc/caddy/Caddyfile:ro \
  -v /var/lib/caddy/data:/data \
  -v /var/lib/caddy/config:/config \
  caddy:2.10-alpine

cat > /usr/local/bin/horon-backup.sh <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
umask 077
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
trap 'docker exec horon-relay rm -f "/tmp/snapshot-${STAMP}.hn" >/dev/null 2>&1 || true' EXIT
docker exec horon-relay horon-network --home /data backup "/tmp/snapshot-${STAMP}.hn" >/dev/null
docker cp "horon-relay:/tmp/snapshot-${STAMP}.hn" "/var/backups/horon/snapshot-${STAMP}.hn"
chmod 600 "/var/backups/horon/snapshot-${STAMP}.hn"
find /var/backups/horon -name 'snapshot-*.hn' -mtime +14 -delete
EOF
chmod 700 /usr/local/bin/horon-backup.sh

cat > /etc/systemd/system/horon-backup.service <<'EOF'
[Unit]
Description=Encrypted Horon Network SQLite snapshot
[Service]
Type=oneshot
ExecStart=/usr/local/bin/horon-backup.sh
EOF

cat > /etc/systemd/system/horon-backup.timer <<'EOF'
[Unit]
Description=Daily Horon Network encrypted backup
[Timer]
OnCalendar=daily
Persistent=true
[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable --now horon-backup.timer
