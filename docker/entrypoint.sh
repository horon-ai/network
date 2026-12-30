#!/bin/sh
set -eu

HOME_DIR="${HORON_NETWORK_HOME:-${RAILWAY_VOLUME_MOUNT_PATH:-/data}}"

if [ -L "$HOME_DIR" ]; then
    echo "[horon-network] Error: data directory '${HOME_DIR}' must not be a symlink." >&2
    exit 1
fi

# Platforms such as Railway mount volumes owned by root unless RAILWAY_RUN_UID=0 is set.
# When explicitly started as root, fix mount ownership and immediately drop to UID 10001
# so horon-network itself never runs as root.
if [ "$(id -u)" -eq 0 ]; then
    mkdir -p "$HOME_DIR"
    chown 10001:10001 "$HOME_DIR"
    chmod 700 "$HOME_DIR"
    exec setpriv --reuid=10001 --regid=10001 --clear-groups "$0" "$@"
fi

# Pass explicit horon-network CLI subcommands through unchanged (e.g. setup, doctor, health, backup).
if [ "$#" -gt 0 ] && [ "$1" != "serve-auto" ]; then
    exec horon-network "$@"
fi

LISTEN_PORT="${PORT:-8787}"
case "$LISTEN_PORT" in
    ''|*[!0-9]*)
        echo "[horon-network] Error: PORT must be a decimal integer in 1..65535." >&2
        exit 1
        ;;
esac
if [ "$LISTEN_PORT" -lt 1 ] || [ "$LISTEN_PORT" -gt 65535 ]; then
    echo "[horon-network] Error: PORT must be between 1 and 65535." >&2
    exit 1
fi
BIND_ADDR="${HORON_NETWORK_BIND:-0.0.0.0:${LISTEN_PORT}}"

if [ ! -d "$HOME_DIR" ]; then
    mkdir -p "$HOME_DIR"
    chmod 700 "$HOME_DIR" || true
fi

if [ ! -w "$HOME_DIR" ]; then
    echo "[horon-network] Error: data directory '${HOME_DIR}' is not writable by UID $(id -u)." >&2
    echo "[horon-network] Fix bind-mount ownership (chown 10001:10001) or set RAILWAY_RUN_UID=0 on Railway." >&2
    exit 1
fi

if [ ! -f "${HOME_DIR}/endpoint.json" ]; then
    BOOTSTRAP_OUT=$(horon-network --home "$HOME_DIR" setup --bind "127.0.0.1:${LISTEN_PORT}" --no-start --json)
    RELAY_FP=$(printf '%s' "$BOOTSTRAP_OUT" | sed -n 's/.*"relay":"\([0-9a-f]\{64\}\)".*/\1/p')
    echo "[horon-network] Initialized new relay home at ${HOME_DIR} (private keys stored only on volume)." >&2
    if [ -n "$RELAY_FP" ]; then
        echo "[horon-network] Public relay fingerprint: ${RELAY_FP}" >&2
    fi
    echo "[horon-network] Enroll clients with: horon-network --home ${HOME_DIR} register <id> <fingerprint> --human" >&2
fi

exec horon-network --home "$HOME_DIR" serve --bind "$BIND_ADDR"
