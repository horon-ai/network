#!/usr/bin/env bash
set -euo pipefail
umask 077

# Create an encrypted, consistent SQLite snapshot from a running Docker Compose relay.
# Store /data/store.key and /data/actor-admin.key separately from the snapshot!

BACKUP_DIR="${1:-./backups}"
if [ -L "$BACKUP_DIR" ]; then
  echo "Error: backup directory '${BACKUP_DIR}' must not be a symlink." >&2
  exit 1
fi
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
TMP_NAME="snapshot-${STAMP}.hn"

mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

cleanup() {
  docker compose exec -T horon-relay rm -f "/tmp/${TMP_NAME}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker compose exec -T horon-relay horon-network --home /data backup "/tmp/${TMP_NAME}" >/dev/null
docker compose cp "horon-relay:/tmp/${TMP_NAME}" "${BACKUP_DIR}/${TMP_NAME}"
chmod 600 "${BACKUP_DIR}/${TMP_NAME}"

echo "Encrypted backup saved to ${BACKUP_DIR}/${TMP_NAME}"
echo "Reminder: restore requires store.key and actor-admin.key stored separately."
