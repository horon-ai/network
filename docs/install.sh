#!/bin/sh
# Horon Network one-line SHA-256-verified installer and runner.
# Usage:
#   curl -fsSL https://horon-ai.github.io/network/install.sh | sh
#   curl -fsSL https://horon-ai.github.io/network/install.sh | sh -s -- join 'hni1_...'
set -eu
umask 077

DEFAULT_BASE_URL="https://github.com/horon-ai/network/releases/latest/download"
BASE_URL="${HORON_RELEASE_BASE_URL:-$DEFAULT_BASE_URL}"
BASE_URL="${BASE_URL%/}"
INSTALL_DIR="${HORON_INSTALL_DIR:-${HOME}/.local/bin}"

fail() {
    printf 'horon-network install error: %s\n' "$1" >&2
    exit 1
}

is_loopback_http() {
    case "$1" in
        http://127.0.0.1|http://127.0.0.1:*|http://127.0.0.1/*|\
        http://localhost|http://localhost:*|http://localhost/*|\
        'http://[::1]'|'http://[::1]:'*|'http://[::1]/'*)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

validate_base_url() {
    case "$1" in
        *'
'*)
            fail "HORON_RELEASE_BASE_URL must not contain newlines"
            ;;
    esac
    if ! printf '%s\n' "$1" | grep -Eq '^https?://[][A-Za-z0-9._:/%+-]+$'; then
        fail "HORON_RELEASE_BASE_URL contains unsafe or whitespace characters"
    fi
    case "$1" in
        https://*)
            PROTO_MODE="https"
            ;;
        http://*)
            if is_loopback_http "$1"; then
                PROTO_MODE="loopback_http"
            else
                fail "refusing non-HTTPS release URL: $1 (only https:// or loopback http:// is allowed)"
            fi
            ;;
        *)
            fail "unsupported HORON_RELEASE_BASE_URL scheme: $1"
            ;;
    esac
}

detect_asset() {
    OS="$(uname -s 2>/dev/null || printf 'unknown')"
    ARCH="$(uname -m 2>/dev/null || printf 'unknown')"
    case "${OS}:${ARCH}" in
        Linux:x86_64|Linux:amd64)
            ASSET="horon-network-x86_64-unknown-linux-gnu"
            ;;
        Darwin:arm64|Darwin:aarch64)
            ASSET="horon-network-aarch64-apple-darwin"
            ;;
        *)
            printf 'horon-network: no prebuilt release binary is published for %s/%s.\n' "$OS" "$ARCH" >&2
            printf 'Install from source with Rust (1.101+):\n' >&2
            printf '  cargo install --git https://github.com/horon-ai/network --branch dev --locked horon-network\n' >&2
            if [ "$#" -gt 0 ]; then
                printf 'Then re-run: horon-network' >&2
                for arg in "$@"; do
                    printf ' %s' "$arg" >&2
                done
                printf '\n' >&2
            fi
            exit 1
            ;;
    esac
}

download_file() {
    url="$1"
    dest="$2"
    if command -v curl >/dev/null 2>&1; then
        if [ "$PROTO_MODE" = "https" ]; then
            curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --connect-timeout 20 -o "$dest" "$url"
        else
            curl -fsSL --proto '=http,https' --max-redirs 3 --connect-timeout 20 -o "$dest" "$url"
        fi
    elif command -v wget >/dev/null 2>&1; then
        if [ "$PROTO_MODE" = "https" ]; then
            wget -q --https-only --max-redirect=5 --timeout=20 -O "$dest" "$url"
        else
            wget -q --max-redirect=3 --timeout=20 -O "$dest" "$url"
        fi
    else
        fail "neither curl nor wget is installed"
    fi
}

sha256_file() {
    target="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$target" | awk '{print tolower($1)}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$target" | awk '{print tolower($1)}'
    else
        fail "neither sha256sum nor shasum is installed; cannot verify download integrity"
    fi
}

PROTO_MODE=""
ASSET=""
validate_base_url "$BASE_URL"
detect_asset "$@"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/horon-install.XXXXXX")"
chmod 700 "$TMP_DIR"
cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT HUP INT TERM

SUMS_FILE="${TMP_DIR}/SHA256SUMS"
BIN_FILE="${TMP_DIR}/${ASSET}"

download_file "${BASE_URL}/SHA256SUMS" "$SUMS_FILE" || fail "failed to download ${BASE_URL}/SHA256SUMS"
download_file "${BASE_URL}/${ASSET}" "$BIN_FILE" || fail "failed to download ${BASE_URL}/${ASSET}"

EXPECTED_SHA="$(awk -v asset="$ASSET" '
    NF >= 2 {
        file = $2
        sub(/^\*/, "", file)
        if (file == asset) {
            print tolower($1)
            exit
        }
    }
' "$SUMS_FILE")"

if ! printf '%s\n' "$EXPECTED_SHA" | grep -Eq '^[0-9a-f]{64}$'; then
    fail "SHA256SUMS does not contain a valid checksum entry for ${ASSET}"
fi

ACTUAL_SHA="$(sha256_file "$BIN_FILE")"
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
    fail "SHA-256 mismatch for ${ASSET} (expected ${EXPECTED_SHA}, got ${ACTUAL_SHA})"
fi

mkdir -p "$INSTALL_DIR"
chmod 755 "$BIN_FILE"
mv "$BIN_FILE" "${INSTALL_DIR}/horon-network"

PATH="${INSTALL_DIR}:${PATH}"
export PATH

rm -rf "$TMP_DIR"
trap - EXIT HUP INT TERM

if [ "$#" -gt 0 ]; then
    exec "${INSTALL_DIR}/horon-network" "$@"
fi

printf 'Installed horon-network to %s/horon-network (SHA-256 verified).\n' "$INSTALL_DIR"
printf 'Add %s to your PATH, then run:\n' "$INSTALL_DIR"
printf '  horon-network gui\n'
printf '  horon-network invite-link <room> --e2ee\n'
printf "  horon-network join '<invite-token-or-url>'\n"
